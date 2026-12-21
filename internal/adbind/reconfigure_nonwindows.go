//go:build !windows

package adbind

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/handlers"
	"github.com/otuschhoff/adbind/pkg/hostconfig"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/proxygeneration"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/ldap/v3"
)

const (
	maxBootstrapLDAPIPs            = 2
	maxReloadKRBCandidates         = 64
	reloadSSHRecoveryTimeout       = 5 * time.Second
	reloadProxyProbeTimeoutSeconds = 2
)

func runtimeTopology(routing *dcrouter.Owner) any {
	if routing == nil {
		return nil
	}
	type topology struct {
		Domain    string
		Site      string
		MatchedIP string
		DCs       []dcrouter.DC
		Routing   any
	}
	domains := routing.GetKnownDomains()
	slices.Sort(domains)
	snapshots := make([]topology, 0, len(domains))
	for _, name := range domains {
		router := routing.GetDomainRouter(name)
		if router == nil {
			continue
		}
		dcs := router.GetAllDCs()
		slices.SortFunc(dcs, func(left, right dcrouter.DC) int { return cmp.Compare(left.FQDN, right.FQDN) })
		for index := range dcs {
			slices.SortFunc(dcs[index].IPs, netip.Addr.Compare)
		}
		snapshots = append(snapshots, topology{Domain: name, Site: routing.GetDomainSite(name), MatchedIP: routing.GetDomainSiteMatchedIP(name), DCs: dcs, Routing: router.RoutingIdentity()})
	}
	addresses, _ := net.InterfaceAddrs()
	local := make([]string, 0, len(addresses))
	for _, address := range addresses {
		local = append(local, address.String())
	}
	slices.Sort(local)
	return struct {
		Domains    []topology
		Interfaces []string
	}{snapshots, local}
}

func (g reloadGeneration) renderHostPlan(cfg *config.Config) ([]hostconfig.Change, error) {
	infrastructure := g.infrastructure
	kerberosReady := false
	if infrastructure != nil && infrastructure.Kerberos != nil && g.options.Routing != nil {
		if router := g.options.Routing.GetDomainRouter(cfg.Domain.DNSDomain); router != nil {
			kerberosReady = len(router.GetAllDCsWithRole(dcrouter.DCRoleKRB)) > 0
		}
	}
	return g.renderHostPlanWithReadiness(cfg, infrastructure != nil && infrastructure.DNS != nil, kerberosReady)
}

func (g reloadGeneration) renderHostPlanWithReadiness(cfg *config.Config, dnsReady, kerberosReady bool) ([]hostconfig.Change, error) {
	owner := g.owner
	policy := cfg.HostIntegration.WithDefaults()
	if !policy.Enabled() {
		return nil, nil
	}
	if owner == nil {
		return nil, errors.New("host integration requires an ownership journal")
	}
	if err := hostconfig.ValidateIncludes(policy); err != nil {
		return nil, fmt.Errorf("validate host integration includes: %w", err)
	}
	var baseline []byte
	var err error
	if policy.Resolver {
		baseline, err = owner.Baseline(policy.ResolverPath)
		if err != nil {
			return nil, fmt.Errorf("read managed resolver baseline: %w", err)
		}
	}
	var trusted []string
	for _, name := range g.options.Routing.GetKnownDomains() {
		if len(g.options.Routing.GetDomainRouter(name).GetAllDCsWithRole(dcrouter.DCRoleKRB)) > 0 {
			trusted = append(trusted, name)
		}
	}
	changes, err := hostconfig.Render(policy, hostconfig.RenderInput{
		Domain: cfg.Domain.DNSDomain, TrustedDomains: trusted, ResolverBaseline: baseline, DNSReady: dnsReady, KerberosReady: kerberosReady,
	})
	if err != nil {
		return nil, fmt.Errorf("render host integration changes: %w", err)
	}
	return changes, nil
}

func runtimeFactory(appLogger *logging.Logger, template ldapclient.Config, options domain.BootstrapOptions, infrastructure *domain.Infrastructure, owner *hostconfig.Manager, logDuration, logStats bool, statsInterval time.Duration) reconfigure.Prepare {
	return generationFactory(appLogger, template, options, infrastructure, owner, logDuration, logStats, statsInterval, "", nil, nil)
}

func resolveReloadLDAPController(ctx context.Context, logger *logging.Logger, host string, resolver *dns.CachingResolver) (dcrouter.DC, error) {
	var addresses []string
	if address, err := netip.ParseAddr(host); err == nil {
		addresses = []string{address.String()}
	} else {
		lookup := func(ctx context.Context, host string) ([]string, error) {
			return dns.LookupHostCachedContext(ctx, logger, host)
		}
		if resolver != nil {
			lookup = resolver.LookupHost
		}
		addresses, err = lookup(ctx, host)
		if err != nil {
			return dcrouter.DC{}, fmt.Errorf("resolve reload LDAP host: %w", err)
		}
	}
	controller := dcrouter.DC{FQDN: host}
	for _, raw := range addresses {
		if address, err := netip.ParseAddr(raw); err == nil && len(controller.IPs) < maxBootstrapLDAPIPs {
			controller.IPs = append(controller.IPs, address)
		}
	}
	if len(controller.IPs) == 0 {
		return dcrouter.DC{}, errors.New("no bootstrap-resolved LDAP addresses")
	}
	return controller, nil
}

func applyReloadHostPlan(ctx context.Context, owner *hostconfig.Manager, plan []hostconfig.Change, reloadSSH bool) error {
	if len(plan) == 0 {
		return nil
	}
	validate := func() error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("validate reload host configuration: %w", err)
		}
		if reloadSSH {
			return hostconfig.ValidateAndReloadSSH(ctx)
		}
		return nil
	}
	if err := owner.ApplyValidated(plan, validate); err != nil {
		applyErr := fmt.Errorf("apply reload host configuration: %w", err)
		if reloadSSH {
			recoveryCtx, cancel := context.WithTimeout(context.Background(), reloadSSHRecoveryTimeout)
			defer cancel()
			return errors.Join(applyErr, hostconfig.ValidateAndReloadSSH(recoveryCtx))
		}
		return applyErr
	}
	return nil
}

func generationFactory(appLogger *logging.Logger, template ldapclient.Config, options domain.BootstrapOptions, infrastructure *domain.Infrastructure, owner *hostconfig.Manager, logDuration, logStats bool, statsInterval time.Duration, proxyState string, hostReady func() (bool, bool), enumeration *identityquery.EnumerationAccounting) reconfigure.Prepare {
	if options.Routing == nil {
		options.Routing = dcrouter.NewOwner(appLogger)
	}
	if options.KerberosOwner == nil {
		options.KerberosOwner = krb5.NewOwnerWithPersistence(appLogger, options.CacheWriter.State.Persistence(), options.Resolver, krb5.RoutingTopology{Routing: options.Routing})
	}
	template.Routing = options.Routing
	template.LoopGuard = options.Routing.LoopGuard()
	template.KerberosOwner = options.KerberosOwner
	setup := reloadGeneration{
		logger:   appLogger,
		template: template, options: options, infrastructure: infrastructure, owner: owner,
		logDuration: logDuration, logStats: logStats, statsInterval: statsInterval,
		proxyState: proxyState, hostReady: hostReady, enumeration: enumeration,
	}
	return setup.prepare
}

type reloadGeneration struct {
	logger *logging.Logger

	template              ldapclient.Config
	options               domain.BootstrapOptions
	infrastructure        *domain.Infrastructure
	owner                 *hostconfig.Manager
	logDuration, logStats bool
	statsInterval         time.Duration
	proxyState            string
	hostReady             func() (bool, bool)
	enumeration           *identityquery.EnumerationAccounting
}

func (g reloadGeneration) ldapConfig(cfg *config.Config) ldapclient.Config {
	ldapConfig := g.template
	ldapConfig.Resolver = g.options.Resolver
	ldapConfig.Dialer = nil
	ldapConfig.ProxySearch = cfg.LinuxLDAPProxyEnabled() || cfg.AutomountSyncEnabled() || cfg.QueryDirectoryReadsEnabled()
	ldapConfig.KerberosKeytab, ldapConfig.KerberosPrincipal, ldapConfig.KerberosServiceSPN, ldapConfig.KerberosKDCOverride, ldapConfig.KerberosKrbtgtKDCOverride = "", "", "", "", ""
	ldapConfig.JoinIdentity = nil
	ldapConfig.Server, ldapConfig.BindDN, ldapConfig.BindPassword = cfg.LDAP.Server, cfg.LDAP.BindDN, cfg.LDAP.BindPassword
	ldapConfig.BaseDN, ldapConfig.HomeDirBasePath, ldapConfig.PageSize = cfg.LDAP.BaseDN, cfg.LDAP.HomeDirBase, cfg.LDAP.PageSize
	ldapConfig.UseTLS, ldapConfig.TLSCAFile, ldapConfig.Isolated = cfg.LDAP.UseTLS, cfg.LDAP.TLSCAFile, true
	ldapConfig.Trust, ldapConfig.Protection, ldapConfig.TLSRevocation = cfg.LDAPTrust(), cfg.LDAP.Protection, cfg.LDAP.TLSRevocation
	ldapConfig.Domain, ldapConfig.DNSDomain = cfg.Domain.Name, cfg.Domain.DNSDomain
	if cfg.Kerberos != nil {
		ldapConfig.KerberosKeytab, ldapConfig.KerberosPrincipal, ldapConfig.KerberosServiceSPN = cfg.Kerberos.Keytab, cfg.Kerberos.Principal, cfg.Kerberos.ServiceSPN
		ldapConfig.JoinIdentity = cfg.Kerberos.JoinIdentity
		ldapConfig.KerberosKDCOverride, ldapConfig.KerberosKrbtgtKDCOverride = cfg.Kerberos.KDCOverride, cfg.Kerberos.KrbtgtKDCOverride
	}
	return ldapConfig
}

func (g reloadGeneration) prepareLDAP(cfg *config.Config) (ldapclient.Config, domain.BootstrapOptions, bool, error) {
	generationOptions := g.options
	ldapConfig := g.ldapConfig(cfg)
	separateProxy := false
	if g.proxyState != "" && (cfg.LinuxLDAPProxyEnabled() || cfg.AutomountSyncEnabled()) {
		proxyConfig, err := linuxProxyMachineConfig(cfg, ldapConfig)
		if err != nil {
			return ldapclient.Config{}, domain.BootstrapOptions{}, false, err
		}
		identityReads := cfg.WinbindEnabled() || cfg.ReadOnlyQueriesEnabled()
		separateProxy = identityReads && proxyConfig.Protection == protectionModeGSSSeal
		if !identityReads {
			ldapConfig = proxyConfig
			generationOptions.ProxyMachine = true
		}
	}
	return ldapConfig, generationOptions, separateProxy, nil
}

func routeReloadLDAP(ctx context.Context, logger *logging.Logger, ldapConfig *ldapclient.Config, router *dcrouter.Router, dnsDomain string) (dcrouter.DC, error) {
	if ldapConfig.Server == "" {
		if dc, found := router.GetDCWithRole(dcrouter.DCRoleLDAP); found && len(dc.IPs) > 0 {
			ldapConfig.Server = "ldap://" + net.JoinHostPort(strings.TrimSuffix(dc.FQDN, "."), serviceport.LDAPText())
			ldapConfig.Dialer = domain.LDAPDialerWithLoopGuard(dc, ldapConfig.LoopGuard)
			return dc, nil
		}
		ldapConfig.Server = "ldap://" + net.JoinHostPort(dnsDomain, serviceport.LDAPText())
	} else {
		if dc, found := findReloadLDAPController(router, ldaputil.ExtractHostFromURL(ldapConfig.Server)); found {
			ldapConfig.Dialer = domain.LDAPDialerWithLoopGuard(dc, ldapConfig.LoopGuard)
			return dc, nil
		}
	}
	controller, err := resolveReloadLDAPController(ctx, logger, ldaputil.ExtractHostFromURL(ldapConfig.Server), ldapConfig.Resolver)
	if err != nil {
		return dcrouter.DC{}, err
	}
	ldapConfig.Dialer = domain.LDAPDialerWithLoopGuard(controller, ldapConfig.LoopGuard)
	return controller, nil
}

func findReloadLDAPController(router *dcrouter.Router, host string) (dcrouter.DC, bool) {
	host = strings.TrimSuffix(host, ".")
	for _, dc := range router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
		if len(dc.IPs) > 0 && strings.EqualFold(strings.TrimSuffix(dc.FQDN, "."), host) {
			return dc, true
		}
	}
	return dcrouter.DC{}, false
}

func prepareReloadMachine(cfg *config.Config, ldapConfig *ldapclient.Config, generationOptions *domain.BootstrapOptions) (func() error, error) {
	closeMachine := func() error { return nil }
	if !ldapConfig.AllowAnonymousRootBind {
		service, err := ldapConfig.KerberosOwner.NewMachineService(ldapConfig.CredentialBackend, krb5.Config{
			Metrics:  ldapConfig.Metrics,
			Resolver: ldapConfig.Resolver,
			Keytab:   ldapConfig.KerberosKeytab, Principal: ldapConfig.KerberosPrincipal,
			ServiceSPN: ldapConfig.KerberosServiceSPN, DNSDomain: ldapConfig.DNSDomain, Domain: ldapConfig.Domain,
			DebugKrb5: ldapConfig.DebugKrb5, DebugKrb5Cache: ldapConfig.DebugKrb5Cache,
			DebugGSSAPI: ldapConfig.DebugGSSAPI, DebugGSSAPISPNCandidates: ldapConfig.DebugGSSAPISPNCandidates,
		}, ldapConfig.KerberosKDCOverride)
		if err != nil {
			return nil, fmt.Errorf("prepare reload machine credentials: %w", err)
		}
		ldapConfig.MachineService, generationOptions.MachineService = service, service
		closeMachine = func() error {
			cleanup, cancel := context.WithTimeout(context.Background(), cfg.ServiceLimits.WithDefaults().ShutdownTimeout)
			defer cancel()
			return service.Shutdown(cleanup)
		}
	}
	return closeMachine, nil
}

func (g reloadGeneration) prepare(ctx context.Context, cfg *config.Config) (reconfigure.Candidate, error) {
	ldapConfig, generationOptions, separateProxy, err := g.prepareLDAP(cfg)
	if err != nil {
		return reconfigure.Candidate{}, err
	}
	router := g.options.Routing.GetDomainRouter(cfg.Domain.DNSDomain)
	selected, err := routeReloadLDAP(ctx, g.logger, &ldapConfig, router, cfg.Domain.DNSDomain)
	if err != nil {
		return reconfigure.Candidate{}, err
	}
	closeMachine, err := prepareReloadMachine(cfg, &ldapConfig, &generationOptions)
	if err != nil {
		return reconfigure.Candidate{}, err
	}
	client, err := ldapclient.NewADClientContext(ctx, g.logger, ldapConfig)
	if err != nil {
		return reconfigure.Candidate{}, errors.Join(err, closeMachine())
	}
	closeClient := reconfigure.Candidate{Close: func() error { client.Close(); return closeMachine() }}
	if _, withContextSearchErr := client.WithContext(ctx).Search(ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)",
		[]string{"highestCommittedUSN", schema.RootDSEDefaultNamingContext}, nil,
	)); withContextSearchErr != nil {
		return closeClient, fmt.Errorf("probe reload LDAP root DSE: %w", withContextSearchErr)
	}
	generationOptions.ExternalInfrastructure = true
	forwardDNS, forwardKRB, err := g.prepareForwarders(cfg)
	if err != nil {
		return closeClient, err
	}
	var currentDomain *domain.Domain
	if g.proxyState != "" {
		currentDomain, err = domain.StartProtectedGeneration(ctx, g.logger, cfg, generationOptions, client, selected)
	} else {
		currentDomain, err = domain.StartGenerationFromApp(ctx, g.logger, cfg, generationOptions, client)
	}
	if err != nil {
		return closeClient, fmt.Errorf("start reload domain generation: %w", err)
	}
	handler, queries, err := g.prepareHandlers(cfg, currentDomain)
	if err != nil {
		return closeClient, err
	}
	candidate := reconfigure.Candidate{
		Handler: handler, Queries: queries,
		ForwardDNS: forwardDNS,
		ForwardKRB: forwardKRB,
		Close:      g.closeDomain(client, currentDomain, handler),
	}
	setup := reloadProxySetup{
		logger: g.logger,
		config: cfg, ldap: ldapConfig, options: generationOptions,
		controller: selected, state: g.proxyState, separate: separateProxy,
	}
	if err := g.wireCandidate(ctx, &candidate, setup, currentDomain, client, router, handler); err != nil {
		return closeClient, err
	}
	candidate.Commit = g.commit(cfg, handler)
	closeGeneration := candidate.Close
	candidate.Close = func() error { return errors.Join(closeGeneration(), closeMachine()) }
	return candidate, nil
}

func (g reloadGeneration) prepareForwarders(cfg *config.Config) (func(context.Context, []byte) ([]byte, error), func(context.Context, []byte, string) ([]byte, string, string, error), error) {
	privateDNS := dns.NewResolverWithOptions(g.logger, dns.ResolverOptions{
		LoopGuard:            g.options.Routing.LoopGuard(),
		Metrics:              g.options.Metrics,
		Persistence:          g.options.CacheWriter.State.Persistence(),
		NegativeTTL:          time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait:         time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
		BootstrapFallbackDNS: g.options.DNSBootstrapFallback,
		PrimaryDomain:        cfg.Domain.DNSDomain,
		Topology:             g.options.Routing.DNSProvider(cfg.Domain.DNSDomain),
		DebugCache:           g.template.DebugDNSCache,
		DebugLookups:         g.template.DebugDNSLookups,
		DebugManager:         g.options.DebugDNSMgr,
	})
	routes := make(map[string][]string)
	for _, name := range g.options.Routing.GetKnownDomains() {
		if err := configureReloadDNSSite(g.options.Routing, privateDNS, name); err != nil {
			return nil, nil, err
		}
		var candidates []string
		for _, dc := range g.options.Routing.GetDomainRouter(name).GetAllDCsWithRole(dcrouter.DCRoleKRB) {
			for _, address := range dc.IPs {
				if len(candidates) < maxReloadKRBCandidates {
					candidates = append(candidates, net.JoinHostPort(address.String(), strconv.Itoa(serviceport.Kerberos)))
				}
			}
		}
		if len(candidates) > 0 {
			routes[strings.ToUpper(name)] = candidates
		}
	}
	forwardKRB, err := g.options.KerberosOwner.SnapshotForwarder(routes)
	if err != nil {
		return nil, nil, fmt.Errorf("prepare reload Kerberos forwarder: %w", err)
	}
	forwardDNS := func(ctx context.Context, packet []byte) ([]byte, error) {
		return dns.QueryWithResolver(ctx, g.logger, privateDNS, packet)
	}
	return forwardDNS, forwardKRB, nil
}

func configureReloadDNSSite(routing *dcrouter.Owner, resolver dns.Resolver, name string) error {
	site := routing.GetDomainSite(name)
	if site == "" {
		return nil
	}
	servers := routing.GetSiteDNSServers(name)
	if len(servers) == 0 {
		return nil
	}
	resolver.GetServerTierManager().SetSiteServers(name, site, servers)
	if err := resolver.GetServerTierManager().SetSitePreference(name, site); err != nil {
		return fmt.Errorf("set reload DNS site preference: %w", err)
	}
	return nil
}

func (g reloadGeneration) prepareHandlers(cfg *config.Config, currentDomain *domain.Domain) (*handlers.Handler, *identityquery.Service, error) {
	var handler *handlers.Handler
	var err error
	if g.proxyState == "" || cfg.WinbindEnabled() {
		handler, err = handlers.NewDomainHandler(g.logger, currentDomain, currentDomain, cfg.Domain.Name, cfg.Domain.DNSDomain, cfg.ProtocolVersion, cfg)
	}
	if err != nil {
		if currentDomain != nil {
			err = errors.Join(err, currentDomain.Close())
		}
		return nil, nil, fmt.Errorf("prepare reload domain handler: %w", err)
	}
	if handler != nil {
		handler.SetLogCallDuration(g.logDuration)
	}
	var queries *identityquery.Service
	if cfg.ReadOnlyQueriesEnabled() {
		queries, err = handlers.NewDomainIdentityQueriesWithEnumeration(g.logger, currentDomain, cfg, g.enumeration)
		if err != nil {
			if currentDomain != nil {
				err = errors.Join(err, currentDomain.Close())
			}
			return nil, nil, err
		}
	}
	return handler, queries, nil
}

func (g reloadGeneration) closeDomain(client *ldapclient.ADClient, currentDomain *domain.Domain, handler *handlers.Handler) func() error {
	return func() error {
		if handler != nil {
			handler.SetLogCallStats(false, g.statsInterval)
		}
		defer client.Close()
		if currentDomain != nil {
			if closeErr := currentDomain.Close(); closeErr != nil {
				return fmt.Errorf("close reload domain generation: %w", closeErr)
			}
		}
		return nil
	}
}

func (g reloadGeneration) wireCandidate(ctx context.Context, candidate *reconfigure.Candidate, setup reloadProxySetup, currentDomain *domain.Domain, client *ldapclient.ADClient, router *dcrouter.Router, handler *handlers.Handler) error {
	switch {
	case setup.state == "":
		candidate.Ready = func() bool { return reloadDomainReady(currentDomain) }
		return nil
	case currentDomain != nil:
		wired, err := setup.wire(ctx, currentDomain)
		if err != nil {
			return err
		}
		wired.Handler, wired.Queries = candidate.Handler, candidate.Queries
		*candidate = wired
	default:
		candidate.Retire = func() {}
		candidate.ProxyHealth = func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) {
			status := dcrouter.HealthHealthy
			if client.LDAPConn() == nil || client.LDAPConn().IsClosing() {
				status = dcrouter.HealthUnavailable
			}
			return []dcrouter.HealthSnapshot{
				router.RouteHealth(dcrouter.DCRoleDNS), router.RouteHealth(dcrouter.DCRoleKRB),
				{Role: dcrouter.DCRoleLDAP, Status: status},
			}, nil
		}
	}
	closeGeneration := candidate.Close
	candidate.Close = func() error {
		if handler != nil {
			handler.SetLogCallStats(false, g.statsInterval)
		}
		err := closeGeneration()
		client.Close()
		return err
	}
	if !setup.config.WinbindEnabled() {
		candidate.Handler = nil
	}
	if candidate.Ready == nil {
		candidate.Ready = func() bool {
			return client.LDAPConn() != nil && !client.LDAPConn().IsClosing()
		}
	}
	return nil
}

func (g reloadGeneration) commit(cfg *config.Config, handler *handlers.Handler) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("commit reload generation: %w", err)
		}
		var plan []hostconfig.Change
		var err error
		if g.hostReady != nil {
			dnsReady, kerberosReady := g.hostReady()
			plan, err = g.renderHostPlanWithReadiness(cfg, dnsReady, kerberosReady)
		} else {
			plan, err = g.renderHostPlan(cfg)
		}
		if err != nil {
			return err
		}
		if err := applyReloadHostPlan(ctx, g.owner, plan, cfg.HostIntegration.SSH); err != nil {
			return err
		}
		if handler != nil {
			handler.SetLogCallStats(g.logStats, g.statsInterval)
		}
		return nil
	}
}

func reloadDomainReady(current *domain.Domain) bool {
	if current == nil {
		return false
	}
	for _, role := range [...]dcrouter.DCRole{dcrouter.DCRoleLDAP, dcrouter.DCRoleKRB} {
		health := current.RuntimeHealth(role).Status
		if health == dcrouter.HealthUnavailable || health == dcrouter.HealthStopped {
			return false
		}
	}
	return true
}

type reloadProxySetup struct {
	logger *logging.Logger

	config     *config.Config
	ldap       ldapclient.Config
	options    domain.BootstrapOptions
	controller dcrouter.DC
	state      string
	separate   bool
}

func (s *reloadProxySetup) wire(ctx context.Context, current *domain.Domain) (reconfigure.Candidate, error) {
	proxy := current
	if s.separate {
		var err error
		proxy, err = s.startMachineDomain(ctx)
		if err != nil {
			return reconfigure.Candidate{}, errors.Join(err, current.Close())
		}
	}
	candidate, err := proxygeneration.Wire(s.logger, s.config, proxy, s.state, s.options.Routing)
	if err != nil {
		return reconfigure.Candidate{}, errors.Join(err, proxy.Close(), current.Close())
	}
	if s.config.AutomountSyncEnabled() {
		candidate.MachineRead = automount.DomainSessions(proxy)
	}
	if s.separate {
		closeProxy, proxyHealth := candidate.Close, candidate.ProxyHealth
		candidate.Close = func() error { return errors.Join(closeProxy(), current.Close()) }
		candidate.ProxyHealth = func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) {
			health, metrics := proxyHealth()
			health = append(health, current.ProxyRuntimeHealth(dcrouter.DCRoleLDAP))
			return health, metrics
		}
	}
	if s.config.LinuxLDAPProxyEnabled() {
		candidate.Ready = func() bool {
			return linuxProxyMachineReady(proxy) && (!s.separate || linuxProxyMachineReady(current))
		}
	}
	return candidate, nil
}

func (s *reloadProxySetup) startMachineDomain(ctx context.Context) (*domain.Domain, error) {
	cfg, err := linuxProxyMachineConfig(s.config, s.ldap)
	if err != nil {
		return nil, err
	}
	client, err := ldapclient.NewADClientContext(ctx, s.logger, cfg)
	if err != nil {
		return nil, fmt.Errorf("open reload proxy client: %w", err)
	}
	probe := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, reloadProxyProbeTimeoutSeconds, false,
		"(objectClass=*)", []string{schema.RootDSEDefaultNamingContext}, nil)
	if _, probeErr := client.ProxyReadContext(ctx, probe); probeErr != nil {
		client.Close()
		return nil, fmt.Errorf("probe reload proxy LDAP root DSE: %w", probeErr)
	}
	options := s.options
	options.ProxyMachine = true
	proxy, err := domain.StartProtectedGeneration(ctx, s.logger, s.config, options, client, s.controller)
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("start reload proxy domain generation: %w", err)
	}
	if proxy == nil {
		client.Close()
		return nil, errors.New("reload proxy generation returned no domain")
	}
	return proxy, nil
}
