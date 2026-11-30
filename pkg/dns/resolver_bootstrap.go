package dns

import (
	"net"
	"strings"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// NewResolverWithOptions creates a fully initialized DNS resolver with default components.
// It creates the caches and server-tier manager needed by the resolver.
func NewResolverWithOptions(appLogger *logging.Logger, opts ResolverOptions) *CachingResolver {
	return newResolverWithOSLoader(appLogger, opts, func() []string { return loadOSDNSServers(appLogger) })
}

func newResolverWithOSLoader(appLogger *logging.Logger, opts ResolverOptions, load func() []string) *CachingResolver {
	// Create caches
	srvCache := NewMemoryCache(appLogger, opts.NegativeTTL)
	hostCache := NewMemoryHostCache(appLogger, opts.NegativeTTL)

	// Create server tier manager
	tierManager := NewServerTierManager(appLogger, opts.FallbackWait)
	tierManager.SetDebug(opts.DebugManager)

	// Seed domain DNS servers from persisted topology first.
	domainServerCount := seedTierManagerFromTopology(tierManager, opts.Topology)

	// Load usable OS DNS servers.
	osServers := sanitizeBootstrapDNSServers(load())
	if len(osServers) == 0 && domainServerCount == 0 {
		if fallback := bootstrapFallbackDNSServers(appLogger, opts.BootstrapFallbackDNS); fallback != nil {
			osServers = fallback
		}
	}
	tierManager.SetOSServers(osServers)

	// Create config for resolver
	cfg := &Config{
		LoopGuard:      opts.LoopGuard,
		Metrics:        opts.Metrics,
		Persistence:    opts.Persistence,
		Topology:       opts.Topology,
		CacheLimits:    opts.CacheLimits,
		NegativeTTL:    opts.NegativeTTL,
		FallbackWaitMs: int(opts.FallbackWait.Milliseconds()),
		DebugCache:     opts.DebugCache,
		DebugLookups:   opts.DebugLookups,
		PrimaryDomain:  opts.PrimaryDomain,
	}

	return NewResolver(srvCache, hostCache, tierManager, cfg)
}

func bootstrapFallbackDNSServers(appLogger *logging.Logger, configured string) []string {
	fallback := strings.TrimSpace(configured)
	if fallback == "" {
		return nil
	}
	if !isUsableBootstrapDNSServer(fallback) {
		appLogger.Warnf("[DNS-SERVERS] Ignoring invalid --dns-fallback value %q", fallback)
		return nil
	}
	appLogger.Infof("[DNS-SERVERS] Using configured DNS bootstrap fallback server: %s", fallback)
	return []string{fallback}
}

// RefreshDomainServersFromTopology reloads domain tiers from this resolver's provider.
func (r *CachingResolver) RefreshDomainServersFromTopology() {
	seedTierManagerFromTopology(r.tiers, r.topology)
}

// InvalidateDiscoveryRecords removes cached service and host records from this resolver.
func (r *CachingResolver) InvalidateDiscoveryRecords(queries, hosts []string) {
	if r.wire != nil {
		for _, name := range append(append([]string(nil), queries...), hosts...) {
			r.wire.removeName(name)
		}
	}
	for _, query := range queries {
		r.cache.Remove(strings.TrimSuffix(query, "."))
		r.cache.Remove(strings.TrimSuffix(query, ".") + ".")
	}
	for _, host := range hosts {
		r.hostCache.Remove(strings.TrimSuffix(host, "."))
		r.hostCache.Remove(strings.TrimSuffix(host, ".") + ".")
	}
}

// GetServerTierManager returns the ServerTierManager from the resolver.
// This allows external code to configure DNS servers after initialization.
func (r *CachingResolver) GetServerTierManager() *ServerTierManager {
	return r.tiers
}

func seedTierManagerFromTopology(tm *ServerTierManager, provider TopologyDNSProvider) int {
	if tm == nil {
		return 0
	}
	if provider == nil {
		return 0
	}
	total := 0
	for _, domain := range provider.Domains() {
		servers := sanitizeBootstrapDNSServers(provider.DNSServers(domain))
		if len(servers) == 0 {
			continue
		}
		tm.SetDomainServers(domain, servers)
		total += len(servers)
	}
	return total
}

func sanitizeBootstrapDNSServers(servers []string) []string {
	if len(servers) == 0 {
		return nil
	}
	result := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, server := range servers {
		s := strings.TrimSpace(server)
		if !isUsableBootstrapDNSServer(s) {
			continue
		}
		k := strings.ToLower(s)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		result = append(result, s)
	}
	return result
}

func isUsableBootstrapDNSServer(server string) bool {
	server = strings.TrimSpace(server)
	if server == "" {
		return false
	}
	lower := strings.ToLower(server)
	if lower == "0" || lower == "localhost" {
		return false
	}
	ip := net.ParseIP(server)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	return true
}
