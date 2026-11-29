package dns

import (
	"net"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// NewResolverWithOptions creates a fully initialized DNS resolver with default components.
// This is a convenience factory that creates all necessary components (cache, caches, tier manager)
// and returns a ready-to-use Resolver interface.
func NewResolverWithOptions(opts ResolverOptions) Resolver {
	return newResolverWithOSLoader(opts, loadOSDNSServers)
}

func newResolverWithOSLoader(opts ResolverOptions, load func() []string) *resolver {
	// Create caches
	srvCache := NewMemoryCache(opts.NegativeTTL)
	hostCache := NewMemoryHostCache(opts.NegativeTTL)

	// Create server tier manager
	tierManager := NewServerTierManager(opts.FallbackWait)
	tierManager.SetDebug(opts.DebugManager)

	// Seed domain DNS servers from persisted topology first.
	domainServerCount := seedTierManagerFromTopology(tierManager)

	// Load usable OS DNS servers.
	osServers := sanitizeBootstrapDNSServers(load())
	if len(osServers) == 0 && domainServerCount == 0 {
		if fallback := bootstrapFallbackDNSServers(opts.BootstrapFallbackDNS); fallback != nil {
			osServers = fallback
		}
	}
	tierManager.SetOSServers(osServers)

	// Create config for resolver
	cfg := &Config{
		NegativeTTL:    opts.NegativeTTL,
		FallbackWaitMs: int(opts.FallbackWait.Milliseconds()),
		DebugCache:     opts.DebugCache,
		DebugLookups:   opts.DebugLookups,
		PrimaryDomain:  opts.PrimaryDomain,
	}

	return newResolver(srvCache, hostCache, tierManager, cfg)
}

func bootstrapFallbackDNSServers(configured string) []string {
	fallback := strings.TrimSpace(configured)
	if fallback == "" {
		return nil
	}
	if !isUsableBootstrapDNSServer(fallback) {
		logging.Warnf("[DNS-SERVERS] Ignoring invalid --dns-fallback value %q", fallback)
		return nil
	}
	logging.Infof("[DNS-SERVERS] Using configured DNS bootstrap fallback server: %s", fallback)
	return []string{fallback}
}

// RefreshGlobalResolverDomainServersFromTopology reloads resolver domain-server tiers
// from the current topology provider state. It is safe to call repeatedly.
func RefreshGlobalResolverDomainServersFromTopology() {
	current := initializedResolver()
	if current == nil {
		return
	}
	seedTierManagerFromTopology(current.GetServerTierManager())
}

// InvalidateDiscoveryRecords removes cached service and host records associated with discovery attempts.
func InvalidateDiscoveryRecords(queries, hosts []string) {
	if current := initializedResolver(); current != nil {
		current.invalidateDiscoveryRecords(queries, hosts)
	}
}

func (r *resolver) invalidateDiscoveryRecords(queries, hosts []string) {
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

var sharedResolver struct {
	mu      sync.RWMutex
	current *resolver
	init    sync.Once
}

var ipv6Interfaces struct {
	once sync.Once
	has  bool
}

// InitializeGlobalResolver sets up the singleton DNS resolver for the entire application.
// This should be called exactly once during application startup with configuration.
// Subsequent calls are safe (no-op) but only the first call's config is used.
func InitializeGlobalResolver(opts ResolverOptions) {
	sharedResolver.init.Do(func() {
		if opts.PrimaryDomain != "" {
			SetPrimaryDNSDomain(opts.PrimaryDomain)
			SetDefaultLookupDomain(opts.PrimaryDomain)
		}
		current := newResolverWithOSLoader(opts, loadOSDNSServers)
		sharedResolver.mu.Lock()
		sharedResolver.current = current
		sharedResolver.mu.Unlock()
	})
}

// GetResolver returns the singleton DNS resolver instance.
// InitializeGlobalResolver must be called before first use.
func GetResolver() Resolver {
	current := initializedResolver()
	if current == nil {
		panic("DNS resolver not initialized: call InitializeGlobalResolver() during startup")
	}
	return current
}

// IsResolverInitialized reports whether the process-wide resolver has been initialized.
func IsResolverInitialized() bool {
	return initializedResolver() != nil
}

func initializedResolver() *resolver {
	sharedResolver.mu.RLock()
	defer sharedResolver.mu.RUnlock()
	return sharedResolver.current
}

// GetServerTierManager returns the ServerTierManager from the resolver.
// This allows external code to configure DNS servers after initialization.
func (r *resolver) GetServerTierManager() ServerTierManager {
	return r.tiers
}

func seedTierManagerFromTopology(tm ServerTierManager) int {
	if tm == nil {
		return 0
	}
	provider := snapshotTopology().provider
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
