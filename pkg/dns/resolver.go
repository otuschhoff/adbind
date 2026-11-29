package dns

import (
	"context"
	"net"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
)

// CachingResolver keeps application cache, topology and persistence policy above the
// shared DNS mechanics. Every constructor initializes its wire-cache owner.
type CachingResolver struct {
	wire      *wireCache
	cache     Cache
	hostCache HostCache
	tiers     ServerTierManager
	fallback  time.Duration
	negTTL    time.Duration
}

// NewResolver creates a new DNS resolver with caching and fallback timing.
func NewResolver(cache Cache, hostCache HostCache, tiers ServerTierManager, cfg *Config) *CachingResolver {
	return newResolver(cache, hostCache, tiers, cfg)
}

func newResolver(cache Cache, hostCache HostCache, tiers ServerTierManager, cfg *Config) *CachingResolver {
	return &CachingResolver{
		wire:      newWireCache(persist.Global()),
		cache:     cache,
		hostCache: hostCache,
		tiers:     tiers,
		fallback:  time.Duration(cfg.FallbackWaitMs) * time.Millisecond,
		negTTL:    cfg.NegativeTTL,
	}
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

var (
	// LookupTimeout limits each DNS lookup operation.
	LookupTimeout = defaultLookupTimeout
	// FallbackWait delays fallback DNS attempts after the primary request begins.
	FallbackWait = defaultFallbackWait
)

const (
	defaultLookupTimeout = 2 * time.Second
	defaultFallbackWait  = 20 * time.Millisecond
)

// SetLookupTimeout sets the DNS lookup timeout for all queries.
func SetLookupTimeout(timeout time.Duration) {
	if timeout <= 0 {
		timeout = defaultLookupTimeout
	}
	LookupTimeout = timeout
}

// SetFallbackWait sets how long to wait before racing to fallback DNS servers.
func SetFallbackWait(wait time.Duration) {
	if wait <= 0 {
		wait = defaultFallbackWait
	}
	FallbackWait = wait
}
