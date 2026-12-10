package domain

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// BootstrapOptions carries runtime debug/tuning knobs from process startup.
type BootstrapOptions struct {
	Logger *logging.Logger
	// Routing is shared by infrastructure and every generation of the runtime.
	Routing     *dcrouter.Owner
	Metrics     *stats.Collector
	CacheWriter ldapcache.Writer
	Resolver    *dns.CachingResolver
	Observe     observe.Hooks

	// MachineService is borrowed from the composition root across all domains
	// and protected LDAP variants within the same application generation.
	MachineService         *krb5.Service
	KerberosOwner          *krb5.Owner
	DebugLDAP              bool
	Records                *logging.RecordRegistry
	DebugKrb5              bool
	DebugKrb5Cache         bool
	DebugGSSAPI            bool
	DebugGSSAPISPN         bool
	DebugDNSCache          bool
	DebugDNSLookups        bool
	DebugDNSMgr            bool
	DebugDCRouter          bool
	PollInterval           time.Duration
	NoLDAPAutoRefresh      bool
	DNSBootstrapFallback   string
	ExternalInfrastructure bool
	ProxyMachine           bool
}

// BuildConfigFromApp translates app config + runtime flags to domain config.
// The bool return value indicates whether domain lifecycle is enabled.
func BuildConfigFromApp(cfg *config.Config, opts BootstrapOptions) (Config, bool) {
	if cfg == nil || cfg.Kerberos == nil ||
		cfg.Kerberos.Keytab == "" || cfg.Kerberos.Principal == "" || cfg.Domain.DNSDomain == "" {
		return Config{}, false
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 1 * time.Minute
	}
	observeHooks := opts.Observe
	if observeHooks.Logger == nil && opts.Logger != nil {
		observeHooks.Logger = opts.Logger.Slog()
	}
	domainCfg := Config{
		Routing: opts.Routing, Metrics: opts.Metrics, Resolver: opts.Resolver, Observe: observeHooks,
		CacheWriter: opts.CacheWriter, MachineService: opts.MachineService, KerberosOwner: opts.KerberosOwner,
		CredentialBackend: cfg.CredentialBackend(), ServiceLimits: cfg.ServiceLimits,
		WatchedDNLimit: cfg.CacheLimits.WatchedDNLimit, DNSDomain: cfg.Domain.DNSDomain,
		HomeDirBasePath: cfg.LDAP.HomeDirBase, KerberosKeytab: cfg.Kerberos.Keytab,
		KerberosPrincipal: cfg.Kerberos.Principal, JoinIdentity: cfg.Kerberos.JoinIdentity,
		KerberosServiceSPN: cfg.Kerberos.ServiceSPN, KerberosKDCOverride: cfg.Kerberos.KDCOverride,
		KerberosKrbtgtKDCOverride: cfg.Kerberos.KrbtgtKDCOverride, LDAPPageSize: cfg.LDAP.PageSize,
		LDAPProxyReads: cfg.LinuxLDAPProxyEnabled() || cfg.AutomountSyncEnabled() || cfg.QueryDirectoryReadsEnabled(),
		LDAPBaseDN:     cfg.LDAP.BaseDN, LDAPServer: cfg.LDAP.Server,
		UseTLS: cfg.LDAP.UseTLS, TLSCAFile: cfg.LDAP.TLSCAFile, TLSRevocation: cfg.LDAP.TLSRevocation,
		Protection: cfg.LDAP.Protection, LDAPTrust: cfg.LDAPTrust(),
		ExternalInfrastructure: opts.ExternalInfrastructure, IsolatedKerberos: opts.ExternalInfrastructure,
		DisableLDAPReadHedge: cfg.LDAP.DisableReadHedge, Records: opts.Records,
		NegativeDNSCacheTTL:       time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		DNSFallbackWait:           time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
		DNSBootstrapFallback:      strings.TrimSpace(opts.DNSBootstrapFallback),
		PollInterval:              pollInterval,
		TrustDomainRescanInterval: time.Duration(cfg.Domain.TrustDomainRescanMins) * time.Minute,
		DCRescanInterval:          time.Duration(cfg.Domain.DCRescanMins) * time.Minute,
		SiteRescanInterval:        time.Duration(cfg.Domain.SiteRescanMins) * time.Minute,
		EnableCLDAP:               cfg.Domain.EnableCLDAP,
		DisableLDAPAutoRefresh:    opts.NoLDAPAutoRefresh,
	}
	applyBootstrapDebugFlags(&domainCfg, opts)
	return domainCfg, true
}

func applyBootstrapDebugFlags(domainCfg *Config, opts BootstrapOptions) {
	domainCfg.DebugLDAP = opts.DebugLDAP
	domainCfg.DebugKrb5 = opts.DebugKrb5
	domainCfg.DebugKrb5Cache = opts.DebugKrb5Cache
	domainCfg.DebugGSSAPI = opts.DebugGSSAPI
	domainCfg.DebugGSSAPISPN = opts.DebugGSSAPISPN
	domainCfg.DebugDNSCache = opts.DebugDNSCache
	domainCfg.DebugDNSLookups = opts.DebugDNSLookups
	domainCfg.DebugDNSMgr = opts.DebugDNSMgr
}

// StartFromApp constructs and starts a Domain from application config.
// Returns (nil, nil) when domain lifecycle is not enabled.
func StartFromApp(ctx context.Context, appLogger *logging.Logger, cfg *config.Config, opts BootstrapOptions) (*Domain, error) {
	if cfg != nil {
		if cfg.Profile() == config.WindowsProxyProfile {
			return nil, config.ErrRuntimeUnsupported
		}
		if err := cfg.RequireLegacyRuntime(); err != nil {
			return nil, fmt.Errorf("start domain from app configuration: %w", err)
		}
	}
	if opts.ExternalInfrastructure {
		return startWithExternalInfrastructure(ctx, appLogger, cfg, opts)
	}
	if opts.CacheWriter.State == nil {
		opts.CacheWriter.State = ldapcache.NewState(appLogger, nil)
	}
	dnsLimits, err := configureDomainCaches(cfg, opts.CacheWriter.State)
	if err != nil {
		return nil, err
	}
	domainCfg, enabled := BuildConfigFromApp(cfg, opts)
	if !enabled {
		return nil, nil //nolint:nilnil // Exported API returns (nil, nil) when domain is disabled in config.
	}

	if domainCfg.Routing == nil {
		domainCfg.Routing = dcrouter.NewOwner(appLogger)
	}
	if opts.DebugDCRouter {
		domainCfg.Routing.SetDCRouterDebug(true)
	}
	// Restore may refresh site SRV records, so build the resolver first.
	if domainCfg.Resolver == nil {
		domainCfg.Resolver = dns.NewResolverWithOptions(appLogger, dns.ResolverOptions{
			LoopGuard:            domainCfg.Routing.LoopGuard(),
			Metrics:              opts.Metrics,
			Persistence:          opts.CacheWriter.State.Persistence(),
			CacheLimits:          dnsLimits,
			NegativeTTL:          domainCfg.NegativeDNSCacheTTL,
			FallbackWait:         domainCfg.DNSFallbackWait,
			DebugCache:           domainCfg.DebugDNSCache,
			DebugLookups:         domainCfg.DebugDNSLookups,
			DebugManager:         domainCfg.DebugDNSMgr,
			PrimaryDomain:        domainCfg.DNSDomain,
			Topology:             domainCfg.Routing.DNSProvider(domainCfg.DNSDomain),
			BootstrapFallbackDNS: domainCfg.DNSBootstrapFallback,
		})
	}

	restoreDNSRouting(appLogger, domainCfg.Routing, opts.CacheWriter.State.Persistence(), domainCfg.Resolver)

	d, err := New(appLogger, domainCfg)
	if err != nil {
		return nil, err
	}
	if err := d.Start(ctx, domainCfg); err != nil {
		return nil, errors.Join(err, d.Close())
	}
	return d, nil
}

// Infrastructure holds the local DNS and Kerberos services that started successfully.
// Either service may be nil if its listener could not start.
type Infrastructure struct {
	DNS      *dns.ResolverService
	Kerberos *krb5.ProxyService
	Resolver *dns.CachingResolver
}

// StartInfrastructureFromApp starts legacy runtime infrastructure using the default forwarders.
func StartInfrastructureFromApp(appLogger *logging.Logger, cfg *config.Config, opts BootstrapOptions) (*Infrastructure, error) {
	return StartInfrastructureWithForwarders(appLogger, cfg, opts, InfrastructureForwarders{})
}

// InfrastructureForwarders optionally override DNS and Kerberos request forwarding.
// A nil function leaves that protocol's default forwarding in place.
type InfrastructureForwarders struct {
	DNS      func(context.Context, []byte) ([]byte, error)
	Kerberos func(context.Context, []byte, string) ([]byte, string, string, error)
}

func infrastructureResolver(appLogger *logging.Logger, cfg *config.Config, opts BootstrapOptions, dnsLimits dns.CacheLimits) *dns.CachingResolver {
	if opts.Resolver != nil {
		return opts.Resolver
	}
	return dns.NewResolverWithOptions(appLogger, dns.ResolverOptions{
		LoopGuard:            opts.Routing.LoopGuard(),
		Metrics:              opts.Metrics,
		Persistence:          opts.CacheWriter.State.Persistence(),
		CacheLimits:          dnsLimits,
		NegativeTTL:          time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait:         time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
		DebugCache:           opts.DebugDNSCache,
		DebugLookups:         opts.DebugDNSLookups,
		DebugManager:         opts.DebugDNSMgr,
		PrimaryDomain:        cfg.Domain.DNSDomain,
		Topology:             opts.Routing.DNSProvider(cfg.Domain.DNSDomain),
		BootstrapFallbackDNS: opts.DNSBootstrapFallback,
	})
}

// StartInfrastructureWithForwarders configures the legacy runtime's caches and
// starts its loopback DNS and Kerberos listeners. Configuration errors are
// returned; listener failures are logged and do not prevent partial startup.
func StartInfrastructureWithForwarders(appLogger *logging.Logger, cfg *config.Config, opts BootstrapOptions, forwarders InfrastructureForwarders) (*Infrastructure, error) {
	if cfg == nil {
		return nil, errors.New("infrastructure requires configuration")
	}
	if cfg.Profile() == config.WindowsProxyProfile {
		return nil, config.ErrRuntimeUnsupported
	}
	if opts.Routing == nil {
		opts.Routing = dcrouter.NewOwner(appLogger)
	}
	if err := cfg.RequireLegacyRuntime(); err != nil {
		return nil, fmt.Errorf("start domain infrastructure: %w", err)
	}
	limits := cfg.CacheLimits
	policy, err := limits.LDAPPolicy()
	if err != nil {
		return nil, fmt.Errorf("read infrastructure ldap cache limits: %w", err)
	}
	if opts.CacheWriter.State != nil {
		if policyErr := opts.CacheWriter.State.ConfigurePolicy(policy); policyErr != nil {
			return nil, fmt.Errorf("configure infrastructure ldap cache: %w", policyErr)
		}
	}
	dnsLimits, dnsLimitsErr := dns.NewCacheLimits(limits.DNSMaxEntries, limits.DNSMaxBytes)
	if dnsLimitsErr != nil {
		return nil, fmt.Errorf("configure infrastructure dns cache: %w", dnsLimitsErr)
	}
	resolver := infrastructureResolver(appLogger, cfg, opts, dnsLimits)
	restoreDNSRouting(appLogger, opts.Routing, opts.CacheWriter.State.Persistence(), resolver)
	if opts.KerberosOwner == nil {
		opts.KerberosOwner = krb5.NewOwnerWithPersistence(appLogger, opts.CacheWriter.State.Persistence(), resolver, krb5.RoutingTopology{Routing: opts.Routing})
	}
	infrastructure := &Infrastructure{Resolver: resolver}
	if forwarders.DNS == nil {
		infrastructure.DNS, err = dns.StartLocalResolverServiceWithLimits(appLogger, "127.0.0.1:53", cfg.ServiceLimits, resolver)
	} else {
		infrastructure.DNS, err = dns.StartResolverServiceWithHandler(appLogger, "127.0.0.1:53", cfg.ServiceLimits, forwarders.DNS)
	}
	if err != nil {
		appLogger.Warnf("[DOMAIN] DNS proxy unavailable: %v", err)
	}
	infrastructure.Kerberos, err = startInfrastructureKerberos(cfg, opts.KerberosOwner, forwarders)
	if err != nil {
		appLogger.Warnf("[DOMAIN] Kerberos proxy unavailable: %v", err)
	}
	return infrastructure, nil
}

func restoreDNSRouting(appLogger *logging.Logger, routing *dcrouter.Owner, stores *persist.Owner, resolver *dns.CachingResolver) {
	if stores.Active() == nil {
		return
	}
	if err := routing.RestoreStateFromPersist(stores, resolver); err != nil {
		appLogger.Warnf("[DOMAIN] Persistent DC state restore skipped: %v", err)
	}
	resolver.RefreshDomainServersFromTopology()
}

func configureDomainResolvers(appLogger *logging.Logger, cfg *Config, dnsDomain string) {
	if cfg.Routing == nil {
		cfg.Routing = dcrouter.NewOwner(appLogger)
	}
	if cfg.Resolver == nil {
		cfg.Resolver = dns.NewResolverWithOptions(appLogger, dns.ResolverOptions{
			LoopGuard: cfg.Routing.LoopGuard(),
			Metrics:   cfg.Metrics, NegativeTTL: cfg.NegativeDNSCacheTTL, FallbackWait: cfg.DNSFallbackWait,
			DebugCache: cfg.DebugDNSCache, DebugLookups: cfg.DebugDNSLookups, DebugManager: cfg.DebugDNSMgr,
			PrimaryDomain: dnsDomain, Topology: cfg.Routing.DNSProvider(dnsDomain),
			BootstrapFallbackDNS: cfg.DNSBootstrapFallback,
		})
	}
	if cfg.KerberosOwner == nil {
		cfg.KerberosOwner = krb5.NewOwnerWithPersistence(appLogger, cfg.CacheWriter.State.Persistence(), cfg.Resolver, krb5.RoutingTopology{Routing: cfg.Routing})
	}
}

func startInfrastructureKerberos(cfg *config.Config, owner *krb5.Owner, forwarders InfrastructureForwarders) (*krb5.ProxyService, error) {
	if forwarders.Kerberos != nil {
		proxy, err := owner.StartProxyServiceWithForwarder("127.0.0.1:88", cfg.ServiceLimits, forwarders.Kerberos)
		if err != nil {
			return nil, fmt.Errorf("start Kerberos proxy with forwarder: %w", err)
		}
		return proxy, nil
	}
	proxy, err := owner.StartProxyServiceWithLimits("127.0.0.1:88", cfg.ServiceLimits)
	if err != nil {
		return nil, fmt.Errorf("start Kerberos proxy: %w", err)
	}
	return proxy, nil
}

// Close stops each non-nil service and joins any shutdown errors.
func (infrastructure *Infrastructure) Close() error {
	var failures []error
	if infrastructure.DNS != nil {
		failures = append(failures, infrastructure.DNS.Close())
	}
	if infrastructure.Kerberos != nil {
		failures = append(failures, infrastructure.Kerberos.Close())
	}
	return errors.Join(failures...)
}

// LDAPDialer returns a context-aware dialer for the given controller's directory endpoints.
func LDAPDialer(dc dcrouter.DC) DirectoryDialer {
	return LDAPDialerWithLoopGuard(dc, nil)
}

// LDAPDialerWithLoopGuard uses guard before connecting to controller addresses.
func LDAPDialerWithLoopGuard(dc dcrouter.DC, guard *netutil.LoopGuard) DirectoryDialer {
	return DirectoryDialer{dc: toAdDC(dc, ""), guard: guard}
}

// StartGenerationFromApp adopts a probed LDAP client in an isolated generation
// for the legacy runtime. It returns nil without error when domain use is disabled.
func StartGenerationFromApp(ctx context.Context, appLogger *logging.Logger, cfg *config.Config, opts BootstrapOptions, client *ldapclient.ADClient) (*Domain, error) {
	if cfg != nil {
		if cfg.Profile() == config.WindowsProxyProfile {
			return nil, config.ErrRuntimeUnsupported
		}
		if err := cfg.RequireLegacyRuntime(); err != nil {
			return nil, fmt.Errorf("start legacy domain generation: %w", err)
		}
	}
	return StartProtectedGeneration(ctx, appLogger, cfg, opts, client, dcrouter.DC{})
}

// StartProtectedGeneration adopts a positively probed client in an isolated
// routing snapshot. The optional controller supplies pinned endpoint metadata.
// The runtime should use the same routing owner for opts and the LDAP client.
func StartProtectedGeneration(ctx context.Context, appLogger *logging.Logger, cfg *config.Config, opts BootstrapOptions, client *ldapclient.ADClient, controller dcrouter.DC) (*Domain, error) {
	if cfg == nil {
		return nil, errors.New("protected generation requires configuration")
	}
	if err := cfg.RequireSupportedRuntime(); err != nil {
		return nil, fmt.Errorf("start protected domain generation: %w", err)
	}
	if client == nil || client.ServerHost() == "" {
		return nil, errors.New("generation requires a probed LDAP client")
	}
	if opts.CacheWriter.State == nil {
		opts.CacheWriter.State = client.LDAPCacheState()
	}
	opts.ExternalInfrastructure = true
	domainCfg, enabled := BuildConfigFromApp(cfg, opts)
	if !enabled {
		return nil, nil //nolint:nilnil // Exported API returns (nil, nil) when domain is disabled in config.
	}
	if opts.ProxyMachine {
		if err := configureMachineProxyLDAP(cfg, &domainCfg); err != nil {
			return nil, err
		}
	}
	current, err := New(appLogger, domainCfg)
	if err != nil {
		return nil, err
	}
	host := strings.ToLower(strings.TrimSuffix(client.ServerHost(), "."))
	if controller.FQDN != "" {
		current.router.SeedProtectedLDAP(controller)
	}
	current.dcClients[host] = client
	current.ldapEndpoints = make(map[string]string)
	for _, dc := range current.router.GetAllDCsWithRole(dcrouter.DCRoleLDAP) {
		if strings.EqualFold(strings.TrimSuffix(dc.FQDN, "."), host) {
			current.ldapEndpoints[host] = endpointSignature(toAdDC(dc, ""))
			break
		}
	}
	if err := current.Start(ctx, domainCfg); err != nil {
		return nil, errors.Join(err, current.Close())
	}
	current.setState(StateLDAPOnline)
	current.applyRuntimeHealth(current.stateGeneration, dcrouter.HealthSnapshot{Host: host, Role: dcrouter.DCRoleLDAP, Status: dcrouter.HealthHealthy})
	return current, nil
}

func startWithExternalInfrastructure(ctx context.Context, appLogger *logging.Logger, cfg *config.Config, opts BootstrapOptions) (*Domain, error) {
	domainCfg, enabled := BuildConfigFromApp(cfg, opts)
	if !enabled {
		return nil, nil //nolint:nilnil // Helper preserves StartFromApp's (nil, nil) disabled-domain contract.
	}
	domain, err := New(appLogger, domainCfg)
	if err != nil {
		return nil, err
	}
	if err := domain.Start(ctx, domainCfg); err != nil {
		return nil, errors.Join(err, domain.Close())
	}
	return domain, nil
}

func configureDomainCaches(cfg *config.Config, state *ldapcache.State) (dns.CacheLimits, error) {
	if cfg == nil {
		return dns.CacheLimits{}, nil
	}
	limits := cfg.CacheLimits
	policy, err := limits.LDAPPolicy()
	if err != nil {
		return dns.CacheLimits{}, fmt.Errorf("read ldap cache limits: %w", err)
	}
	if policyErr := state.ConfigurePolicy(policy); policyErr != nil {
		return dns.CacheLimits{}, fmt.Errorf("configure ldap cache: %w", policyErr)
	}
	dnsLimits, err := dns.NewCacheLimits(limits.DNSMaxEntries, limits.DNSMaxBytes)
	if err != nil {
		return dns.CacheLimits{}, fmt.Errorf("configure dns cache: %w", err)
	}
	return dnsLimits, nil
}

func configureMachineProxyLDAP(cfg *config.Config, domainCfg *Config) error {
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return fmt.Errorf("resolve machine proxy settings: %w", err)
	}
	domainCfg.Protection = settings.LDAPProxy.Protection
	domainCfg.UseTLS = domainCfg.Protection != "gss_seal"
	domainCfg.LDAPTrust, err = cfg.LDAPTrust().WithProtection(domainCfg.Protection)
	if err != nil {
		return fmt.Errorf("apply machine proxy ldap protection: %w", err)
	}
	domainCfg.LDAPProxyReads = true
	return nil
}
