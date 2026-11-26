//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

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
	"github.com/otuschhoff/adbind/pkg/proxygeneration"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func runtimeTopology() any {
	type topology struct {
		Domain    string
		Site      string
		MatchedIP string
		DCs       []dcrouter.DC
		Routing   any
	}
	domains := dcrouter.GetKnownDomains()
	sort.Strings(domains)
	var snapshots []topology
	for _, name := range domains {
		dcs := dcrouter.GetDomainRouter(name).GetAllDCs()
		sort.Slice(dcs, func(left, right int) bool { return dcs[left].FQDN < dcs[right].FQDN })
		for index := range dcs {
			sort.Slice(dcs[index].IPs, func(left, right int) bool { return dcs[index].IPs[left].Less(dcs[index].IPs[right]) })
		}
		snapshots = append(snapshots, topology{Domain: name, Site: dcrouter.GetDomainSite(name), MatchedIP: dcrouter.GetDomainSiteMatchedIP(name), DCs: dcs, Routing: dcrouter.GetDomainRouter(name).RoutingIdentity()})
	}
	addresses, _ := net.InterfaceAddrs()
	var local []string
	for _, address := range addresses {
		local = append(local, address.String())
	}
	sort.Strings(local)
	return struct {
		Domains    []topology
		Interfaces []string
	}{snapshots, local}
}

func renderHostPlan(owner *hostconfig.Manager, cfg *config.Config, infrastructure *domain.Infrastructure) ([]hostconfig.Change, error) {
	return renderHostPlanWithReadiness(owner, cfg, infrastructure != nil && infrastructure.DNS != nil, infrastructure != nil && infrastructure.Kerberos != nil && len(dcrouter.GetDomainRouter(cfg.Domain.DNSDomain).GetAllDCsWithRole(dcrouter.DCRoleKRB)) > 0)
}

func renderHostPlanWithReadiness(owner *hostconfig.Manager, cfg *config.Config, dnsReady, kerberosReady bool) ([]hostconfig.Change, error) {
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
	for _, name := range dcrouter.GetKnownDomains() {
		if len(dcrouter.GetDomainRouter(name).GetAllDCsWithRole(dcrouter.DCRoleKRB)) > 0 {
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

func runtimeFactory(template ldapclient.Config, options domain.BootstrapOptions, infrastructure *domain.Infrastructure, owner *hostconfig.Manager, logDuration, logStats bool, statsInterval time.Duration) reconfigure.Prepare {
	return generationFactory(template, options, infrastructure, owner, logDuration, logStats, statsInterval, "", nil)
}

func resolveReloadLDAPController(ctx context.Context, host string) (dcrouter.DC, error) {
	var addresses []string
	if address, err := netip.ParseAddr(host); err == nil {
		addresses = []string{address.String()}
	} else {
		addresses, err = dns.GetResolver().LookupHost(ctx, host)
		if err != nil {
			return dcrouter.DC{}, fmt.Errorf("resolve reload LDAP host: %w", err)
		}
	}
	controller := dcrouter.DC{FQDN: host}
	for _, raw := range addresses {
		if address, err := netip.ParseAddr(raw); err == nil && len(controller.IPs) < 2 {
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
			recoveryCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return errors.Join(applyErr, hostconfig.ValidateAndReloadSSH(recoveryCtx))
		}
		return applyErr
	}
	return nil
}

func generationFactory(template ldapclient.Config, options domain.BootstrapOptions, infrastructure *domain.Infrastructure, owner *hostconfig.Manager, logDuration, logStats bool, statsInterval time.Duration, proxyState string, hostReady func() (bool, bool)) reconfigure.Prepare {
	return func(ctx context.Context, cfg *config.Config) (reconfigure.Candidate, error) {
		generationOptions := options
		ldapConfig := template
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
		separateProxy := false
		if proxyState != "" && (cfg.LinuxLDAPProxyEnabled() || cfg.AutomountSyncEnabled()) {
			proxyConfig, err := linuxProxyMachineConfig(cfg, ldapConfig)
			if err != nil {
				return reconfigure.Candidate{}, err
			}
			identityReads := cfg.WinbindEnabled() || cfg.ReadOnlyQueriesEnabled()
			separateProxy = identityReads && proxyConfig.Protection == "gss_seal"
			if !identityReads {
				ldapConfig = proxyConfig
				generationOptions.ProxyMachine = true
			}
		}
		router := dcrouter.GetDomainRouter(cfg.Domain.DNSDomain)
		var selected dcrouter.DC
		if ldapConfig.Server == "" {
			if dc, found := router.GetDCWithRole(dcrouter.DCRoleLDAP); found && len(dc.IPs) > 0 {
				ldapConfig.Server = "ldap://" + net.JoinHostPort(strings.TrimSuffix(dc.FQDN, "."), "389")
				ldapConfig.Dialer = domain.LDAPDialer(dc)
				selected = dc
			}
		} else {
			host := ldaputil.ExtractHostFromURL(ldapConfig.Server)
			for _, dc := range router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
				if len(dc.IPs) > 0 && strings.EqualFold(strings.TrimSuffix(dc.FQDN, "."), strings.TrimSuffix(host, ".")) {
					ldapConfig.Dialer = domain.LDAPDialer(dc)
					selected = dc
					break
				}
			}
		}
		if ldapConfig.Dialer == nil {
			if ldapConfig.Server == "" {
				ldapConfig.Server = "ldap://" + net.JoinHostPort(cfg.Domain.DNSDomain, "389")
			}
			controller, err := resolveReloadLDAPController(ctx, ldaputil.ExtractHostFromURL(ldapConfig.Server))
			if err != nil {
				return reconfigure.Candidate{}, err
			}
			ldapConfig.Dialer = domain.LDAPDialer(controller)
			selected = controller
		}
		closeMachine := func() error { return nil }
		if !ldapConfig.AllowAnonymousRootBind {
			service, err := krb5.NewMachineService(ldapConfig.CredentialBackend, krb5.Config{
				Keytab: ldapConfig.KerberosKeytab, Principal: ldapConfig.KerberosPrincipal,
				ServiceSPN: ldapConfig.KerberosServiceSPN, DNSDomain: ldapConfig.DNSDomain, Domain: ldapConfig.Domain,
				DebugKrb5: ldapConfig.DebugKrb5, DebugKrb5Cache: ldapConfig.DebugKrb5Cache,
				DebugGSSAPI: ldapConfig.DebugGSSAPI, DebugGSSAPISPNCandidates: ldapConfig.DebugGSSAPISPNCandidates,
			}, ldapConfig.KerberosKDCOverride)
			if err != nil {
				return reconfigure.Candidate{}, fmt.Errorf("prepare reload machine credentials: %w", err)
			}
			ldapConfig.MachineService, generationOptions.MachineService = service, service
			closeMachine = func() error {
				cleanup, cancel := context.WithTimeout(context.Background(), cfg.ServiceLimits.WithDefaults().ShutdownTimeout)
				defer cancel()
				return service.Shutdown(cleanup)
			}
		}
		client, err := ldapclient.NewADClientContext(ctx, ldapConfig)
		if err != nil {
			return reconfigure.Candidate{}, errors.Join(err, closeMachine())
		}
		closeClient := reconfigure.Candidate{Close: func() error { client.Close(); return closeMachine() }}
		if _, withContextSearchErr := client.WithContext(ctx).Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{"highestCommittedUSN", "defaultNamingContext"}, nil)); withContextSearchErr != nil {
			return closeClient, fmt.Errorf("probe reload LDAP root DSE: %w", withContextSearchErr)
		}
		generationOptions.ExternalInfrastructure = true
		privateDNS := dns.NewResolverWithOptions(dns.ResolverOptions{NegativeTTL: time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute, FallbackWait: time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond, BootstrapFallbackDNS: options.DNSBootstrapFallback, PrimaryDomain: cfg.Domain.DNSDomain, DebugCache: template.DebugDNSCache, DebugLookups: template.DebugDNSLookups, DebugManager: options.DebugDNSMgr})
		routes := make(map[string][]string)
		for _, name := range dcrouter.GetKnownDomains() {
			if site := dcrouter.GetDomainSite(name); site != "" {
				if servers := dcrouter.GetSiteDNSServers(name); len(servers) > 0 {
					privateDNS.GetServerTierManager().SetSiteServers(name, site, servers)
					if getServerTierManagerSetSitePreferenceErr := privateDNS.GetServerTierManager().SetSitePreference(name, site); getServerTierManagerSetSitePreferenceErr != nil {
						return closeClient, fmt.Errorf("set reload DNS site preference: %w", getServerTierManagerSetSitePreferenceErr)
					}
				}
			}
			var candidates []string
			for _, dc := range dcrouter.GetDomainRouter(name).GetAllDCsWithRole(dcrouter.DCRoleKRB) {
				for _, address := range dc.IPs {
					if len(candidates) < 64 {
						candidates = append(candidates, net.JoinHostPort(address.String(), "88"))
					}
				}
			}
			if len(candidates) > 0 {
				routes[strings.ToUpper(name)] = candidates
			}
		}
		forwardKRB, err := krb5.SnapshotForwarder(routes)
		if err != nil {
			return closeClient, fmt.Errorf("prepare reload Kerberos forwarder: %w", err)
		}
		var currentDomain *domain.Domain
		if proxyState != "" {
			currentDomain, err = domain.StartProtectedGeneration(ctx, cfg, generationOptions, client, selected)
		} else {
			currentDomain, err = domain.StartGenerationFromApp(ctx, cfg, generationOptions, client)
		}
		if err != nil {
			return closeClient, fmt.Errorf("start reload domain generation: %w", err)
		}
		var handler *handlers.Handler
		if proxyState == "" || cfg.WinbindEnabled() {
			handler, err = handlers.NewDomainHandler(currentDomain, currentDomain, cfg.Domain.Name, cfg.Domain.DNSDomain, cfg.ProtocolVersion, cfg)
		}
		if err != nil {
			if currentDomain != nil {
				err = errors.Join(err, currentDomain.Close())
			}
			return closeClient, fmt.Errorf("prepare reload domain handler: %w", err)
		}
		if handler != nil {
			handler.SetLogCallDuration(logDuration)
		}
		var queries *identityquery.Service
		if cfg.ReadOnlyQueriesEnabled() {
			queries, err = handlers.NewDomainIdentityQueries(currentDomain, cfg)
			if err != nil {
				if currentDomain != nil {
					err = errors.Join(err, currentDomain.Close())
				}
				return closeClient, err
			}
		}
		candidate := reconfigure.Candidate{Handler: handler, Queries: queries, ForwardDNS: func(ctx context.Context, packet []byte) ([]byte, error) {
			return dns.QueryWithResolver(ctx, privateDNS, packet)
		}, ForwardKRB: forwardKRB, Close: func() error {
			if handler != nil {
				handler.SetLogCallStats(false, statsInterval)
			}
			var currentDomainCloseErr error
			if currentDomain != nil {
				currentDomainCloseErr = currentDomain.Close()
			}
			client.Close()
			return currentDomainCloseErr
		}}
		if proxyState != "" {
			if currentDomain != nil {
				proxyDomain := currentDomain
				if separateProxy {
					proxyConfig, ldapclientNewADClientContextErr := linuxProxyMachineConfig(cfg, ldapConfig)
					if ldapclientNewADClientContextErr != nil {
						return closeClient, errors.Join(ldapclientNewADClientContextErr, currentDomain.Close())
					}
					proxyClient, ldapclientNewADClientContextErr := ldapclient.NewADClientContext(ctx, proxyConfig)
					if ldapclientNewADClientContextErr != nil {
						return closeClient, errors.Join(ldapclientNewADClientContextErr, currentDomain.Close())
					}
					if _, proxyClientProxyReadContextErr := proxyClient.ProxyReadContext(ctx, ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 2, false,
						"(objectClass=*)", []string{"defaultNamingContext"}, nil)); proxyClientProxyReadContextErr != nil {
						proxyClient.Close()
						return closeClient, errors.Join(proxyClientProxyReadContextErr, currentDomain.Close())
					}
					proxyOptions := generationOptions
					proxyOptions.ProxyMachine = true
					proxyDomain, ldapclientNewADClientContextErr = domain.StartProtectedGeneration(ctx, cfg, proxyOptions, proxyClient, selected)
					if ldapclientNewADClientContextErr != nil {
						proxyClient.Close()
						return closeClient, errors.Join(ldapclientNewADClientContextErr, currentDomain.Close())
					}
				}
				candidate, err = proxygeneration.Wire(cfg, proxyDomain, proxyState)
				if err != nil {
					return closeClient, errors.Join(err, proxyDomain.Close(), currentDomain.Close())
				}
				candidate.Handler = handler
				candidate.Queries = queries
				if cfg.AutomountSyncEnabled() {
					candidate.MachineRead = automount.DomainSessions(proxyDomain)
				}
				if separateProxy {
					closeProxy, proxyHealth := candidate.Close, candidate.ProxyHealth
					candidate.Close = func() error { return errors.Join(closeProxy(), currentDomain.Close()) }
					candidate.ProxyHealth = func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) {
						health, metrics := proxyHealth()
						health = append(health, currentDomain.ProxyRuntimeHealth(dcrouter.DCRoleLDAP))
						return health, metrics
					}
				}
				if cfg.LinuxLDAPProxyEnabled() {
					candidate.Ready = func() bool {
						return linuxProxyMachineReady(proxyDomain) && (!separateProxy || linuxProxyMachineReady(currentDomain))
					}
				}
			} else {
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
					handler.SetLogCallStats(false, statsInterval)
				}
				err := closeGeneration()
				client.Close()
				return err
			}
			if !cfg.WinbindEnabled() {
				candidate.Handler = nil
			}
			if candidate.Ready == nil {
				candidate.Ready = func() bool {
					return client.LDAPConn() != nil && !client.LDAPConn().IsClosing()
				}
			}
		}
		if proxyState == "" {
			candidate.Ready = func() bool {
				for _, role := range []dcrouter.DCRole{dcrouter.DCRoleLDAP, dcrouter.DCRoleKRB} {
					health := currentDomain.RuntimeHealth(role).Status
					if health == dcrouter.HealthUnavailable || health == dcrouter.HealthStopped {
						return false
					}
				}
				return true
			}
		}
		candidate.Commit = func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("commit reload generation: %w", err)
			}
			var plan []hostconfig.Change
			var err error
			if hostReady != nil {
				dnsReady, kerberosReady := hostReady()
				plan, err = renderHostPlanWithReadiness(owner, cfg, dnsReady, kerberosReady)
			} else {
				plan, err = renderHostPlan(owner, cfg, infrastructure)
			}
			if err != nil {
				return err
			}
			if err := applyReloadHostPlan(ctx, owner, plan, cfg.HostIntegration.SSH); err != nil {
				return err
			}
			if handler != nil {
				handler.SetLogCallStats(logStats, statsInterval)
			}
			return nil
		}
		closeGeneration := candidate.Close
		candidate.Close = func() error { return errors.Join(closeGeneration(), closeMachine()) }
		return candidate, nil
	}
}
