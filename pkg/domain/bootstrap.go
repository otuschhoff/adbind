package domain

import (
	"context"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
)

// BootstrapOptions carries runtime debug/tuning knobs from process startup.
type BootstrapOptions struct {
	DebugLDAP            bool
	DebugKrb5            bool
	DebugKrb5Cache       bool
	DebugGSSAPI          bool
	DebugGSSAPISPN       bool
	DebugDNSCache        bool
	DebugDNSLookups      bool
	DebugDNSMgr          bool
	DebugDCRouter        bool
	PollInterval         time.Duration
	NoLDAPAutoRefresh    bool
	DNSBootstrapFallback string
}

// BuildConfigFromApp translates app config + runtime flags to domain config.
// The bool return value indicates whether domain lifecycle is enabled.
func BuildConfigFromApp(cfg *config.Config, opts BootstrapOptions) (Config, bool) {
	if cfg == nil || cfg.Kerberos == nil {
		return Config{}, false
	}
	if cfg.Kerberos.Keytab == "" || cfg.Kerberos.Principal == "" || cfg.Domain.DNSDomain == "" {
		return Config{}, false
	}

	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 1 * time.Minute
	}

	return Config{
		ServiceLimits:             cfg.ServiceLimits,
		MaxWatchedDNs:             cfg.CacheLimits.MaxWatchedDNs,
		DNSDomain:                 cfg.Domain.DNSDomain,
		HomeDirBasePath:           cfg.LDAP.HomeDirBase,
		KerberosKeytab:            cfg.Kerberos.Keytab,
		KerberosPrincipal:         cfg.Kerberos.Principal,
		UseTLS:                    cfg.LDAP.UseTLS,
		DisableLDAPReadHedge:      cfg.LDAP.DisableReadHedge,
		DebugLDAP:                 opts.DebugLDAP,
		NegativeDNSCacheTTL:       time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		DNSFallbackWait:           time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
		DNSBootstrapFallback:      strings.TrimSpace(opts.DNSBootstrapFallback),
		DebugKrb5:                 opts.DebugKrb5,
		DebugKrb5Cache:            opts.DebugKrb5Cache,
		DebugGSSAPI:               opts.DebugGSSAPI,
		DebugGSSAPISPN:            opts.DebugGSSAPISPN,
		DebugDNSCache:             opts.DebugDNSCache,
		DebugDNSLookups:           opts.DebugDNSLookups,
		DebugDNSMgr:               opts.DebugDNSMgr,
		PollInterval:              pollInterval,
		TrustDomainRescanInterval: time.Duration(cfg.Domain.TrustDomainRescanMins) * time.Minute,
		DCRescanInterval:          time.Duration(cfg.Domain.DCRescanMins) * time.Minute,
		SiteRescanInterval:        time.Duration(cfg.Domain.SiteRescanMins) * time.Minute,
		EnableCLDAP:               cfg.Domain.EnableCLDAP,
		DisableLDAPAutoRefresh:    opts.NoLDAPAutoRefresh,
	}, true
}

// StartFromApp constructs and starts a Domain from application config.
// Returns (nil, nil) when domain lifecycle is not enabled.
func StartFromApp(ctx context.Context, cfg *config.Config, opts BootstrapOptions) (*Domain, error) {
	if cfg != nil {
		limits := cfg.CacheLimits
		if err := ldapcache.ConfigurePolicy(ldapcache.Policy{TTL: time.Duration(limits.LDAPTTLSeconds) * time.Second, MaxEntries: limits.LDAPMaxEntries, MaxBytes: limits.LDAPMaxBytes, MaxRecordBytes: limits.LDAPMaxRecordBytes}); err != nil {
			return nil, err
		}
		if err := dns.ConfigureCacheLimits(limits.DNSMaxEntries, limits.DNSMaxBytes); err != nil {
			return nil, err
		}
	}
	domainCfg, enabled := BuildConfigFromApp(cfg, opts)
	if !enabled {
		return nil, nil
	}

	if opts.DebugDCRouter {
		dcrouter.SetDCRouterDebug(true)
	}
	dns.SetTopologyDNSProvider(dcrouter.DNSProvider())

	// RestoreStateFromPersist may trigger site-based SRV refreshes that use the
	// singleton DNS resolver. Initialize it before restore to avoid startup panics.
	dns.InitializeGlobalResolver(dns.ResolverOptions{
		NegativeTTL:          domainCfg.NegativeDNSCacheTTL,
		FallbackWait:         domainCfg.DNSFallbackWait,
		DebugCache:           domainCfg.DebugDNSCache,
		DebugLookups:         domainCfg.DebugDNSLookups,
		DebugManager:         domainCfg.DebugDNSMgr,
		PrimaryDomain:        domainCfg.DNSDomain,
		BootstrapFallbackDNS: domainCfg.DNSBootstrapFallback,
	})

	if persist.Global() != nil {
		if err := dcrouter.RestoreStateFromPersist(); err != nil {
			logging.Warnf("[DOMAIN] Persistent DC state restore skipped: %v", err)
		}
		dns.RefreshGlobalResolverDomainServersFromTopology()
	}

	d, err := New(domainCfg)
	if err != nil {
		return nil, err
	}
	if err := d.Start(ctx, domainCfg); err != nil {
		_ = d.Close()
		return nil, err
	}
	return d, nil
}
