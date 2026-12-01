package dns

import (
	"context"
	"net"
	"time"

	core "github.com/otuschhoff/adbind/internal/dnsowner"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// Cache provides access to cached DNS records (SRV records and negative entries).
type Cache interface {
	// Get retrieves cached DNS records by key
	// Returns (records, isNegativeHit, isExpired)
	Get(key string) ([]*net.SRV, bool, bool)

	// Set stores DNS records with TTL
	Set(key string, records []*net.SRV, ttl time.Duration)

	// SetNegative stores a negative lookup result
	SetNegative(key string, ttl time.Duration)

	// Remove deletes entry from cache
	Remove(key string)

	// Clear removes all entries
	Clear()
}

// HostCache provides access to cached A/AAAA records.
type HostCache interface {
	// Get retrieves cached host addresses
	Get(hostname string) ([]string, bool, bool)

	// Set stores addresses with TTL
	Set(hostname string, addresses []string, ttl time.Duration)

	// SetNegative stores negative lookup result
	SetNegative(hostname string, ttl time.Duration)

	// Remove deletes entry from cache
	Remove(hostname string)

	// Clear removes all entries
	Clear()
}

// LookupPlanReason describes why a particular set of servers was selected
type LookupPlanReason = core.LookupPlanReason

// Resolver performs DNS lookups with caching, server tiers, and fallback timing.
type Resolver interface {
	// LookupSRV queries SRV records with fallback timing
	// Queries preferred servers immediately, fallback servers after delay
	LookupSRV(ctx context.Context, service string) (cname string, addrs []*net.SRV, err error)

	// LookupHost queries A/AAAA records with fallback timing
	LookupHost(ctx context.Context, hostname string) (addrs []string, err error)

	// LookupAddr queries PTR records with fallback timing
	LookupAddr(ctx context.Context, ipAddr string) (names []string, err error)

	// GetServerTierManager returns the underlying ServerTierManager for configuring DNS servers
	GetServerTierManager() *ServerTierManager
}

// Config holds DNS resolver configuration.
type Config struct {
	LoopGuard   *netutil.LoopGuard
	Metrics     *stats.Collector
	Persistence *persist.Owner
	Topology    TopologyDNSProvider

	// CacheLimits bounds this resolver's wire cache.
	CacheLimits CacheLimits

	// NegativeTTL is the time to cache failed lookups
	NegativeTTL time.Duration

	// FallbackWaitMs is the delay before querying fallback servers
	FallbackWaitMs int

	// DebugCache enables debug logging for cache hits/misses
	DebugCache bool

	// DebugLookups enables detailed per-server query logging
	DebugLookups bool

	// PrimaryDomain is the domain to use for queries without explicit domain
	PrimaryDomain string
}

// ResolverOptions configures a new DNS resolver instance.
type ResolverOptions struct {
	LoopGuard   *netutil.LoopGuard
	Metrics     *stats.Collector
	Persistence *persist.Owner
	Topology    TopologyDNSProvider

	// CacheLimits bounds this resolver's wire cache.
	CacheLimits CacheLimits

	// NegativeTTL is the time to cache failed lookups (default: 1 hour)
	NegativeTTL time.Duration

	// FallbackWait is the delay before querying fallback servers (default: 20ms)
	FallbackWait time.Duration

	// DebugCache enables debug logging for cache hits/misses (default: false)
	DebugCache bool

	// DebugLookups enables detailed per-server query logging (default: false)
	DebugLookups bool

	// DebugManager enables DNS manager tier debugging (default: false)
	DebugManager bool

	// PrimaryDomain is the domain to use for queries without explicit domain (optional)
	PrimaryDomain string

	// BootstrapFallbackDNS is an optional DNS server IP used only when
	// no cached DNS-role DC servers exist and OS resolv.conf has no usable servers.
	BootstrapFallbackDNS string
}

// cacheEntry represents a single DNS cache entry.
type cacheEntry struct {
	records  []*net.SRV
	expiry   time.Time
	negative bool // true if this is a negative cache entry (lookup failed)
}

// hostCacheEntry represents a cached A/AAAA record entry.
type hostCacheEntry struct {
	addresses []string
	expiry    time.Time
	negative  bool
}
