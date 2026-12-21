package dns

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// CachingResolver keeps application cache, topology and persistence policy above the
// shared DNS mechanics. Every constructor initializes its wire-cache owner.
type CachingResolver struct {
	guard     *netutil.LoopGuard
	topology  TopologyDNSProvider
	primary   string
	metrics   *stats.Collector
	wire      *wireCache
	cache     Cache
	hostCache HostCache
	tiers     *ServerTierManager
	fallback  time.Duration
	negTTL    time.Duration
	hasIPv6   func() bool
}

// NewResolver creates a new DNS resolver with caching and fallback timing.
func NewResolver(cache Cache, hostCache HostCache, tiers *ServerTierManager, cfg *Config) *CachingResolver {
	if cfg == nil {
		cfg = &Config{}
	}
	return &CachingResolver{
		guard:     cfg.LoopGuard,
		topology:  cfg.Topology,
		primary:   normalizeDomainKey(cfg.PrimaryDomain),
		metrics:   cfg.Metrics,
		wire:      newOwnedWireCache(cfg.Persistence, cfg.CacheLimits),
		cache:     cache,
		hostCache: hostCache,
		tiers:     tiers,
		fallback:  time.Duration(cfg.FallbackWaitMs) * time.Millisecond,
		negTTL:    cfg.NegativeTTL,
		hasIPv6:   sync.OnceValue(detectHasIPv6Interfaces),
	}
}

// LoopGuard returns the resolver's runtime guard, if configured.
func (r *CachingResolver) LoopGuard() *netutil.LoopGuard {
	if r == nil {
		return nil
	}
	return r.guard
}

// PrimaryDomain returns the resolver's configured DNS suffix.
func (r *CachingResolver) PrimaryDomain() string {
	if r == nil {
		return ""
	}
	return r.primary
}

// ObserveDiscovery records an SRV discovery outcome on the resolver's runtime.
func (r *CachingResolver) ObserveDiscovery(domain string, elapsed time.Duration, err error) {
	if r == nil {
		return
	}
	r.metrics.ObserveDCDNSQuery(domain, "", "", elapsed, err)
}

// LookupSRV queries SRV records with fallback timing.
// Preferred servers are queried immediately, fallback servers after the delay.
func (r *CachingResolver) LookupSRV(ctx context.Context, service string) (string, []*net.SRV, error) {
	return r.lookupWireSRV(ctx, service)
}

// LookupHost queries A/AAAA records with the compatibility cache/family policy.
func (r *CachingResolver) LookupHost(ctx context.Context, hostname string) ([]string, error) {
	return r.lookupWireHost(ctx, hostname)
}

// LookupAddr queries PTR records with fallback timing.
func (r *CachingResolver) LookupAddr(ctx context.Context, ipAddr string) ([]string, error) {
	return r.lookupWireAddr(ctx, ipAddr)
}

// SetDefaultLookupDomain selects the server tier for queries without a domain match.
func (r *CachingResolver) SetDefaultLookupDomain(domain string) {
	if r != nil && r.tiers != nil {
		r.tiers.SetDefaultLookupDomain(domain)
	}
}

// LookupTimeout is the default lookup budget used by the application's DNS callers.
// Callers can impose a shorter deadline on their context.
const LookupTimeout = 2 * time.Second
