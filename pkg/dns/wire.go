package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	core "github.com/otuschhoff/adbind/internal/dnsowner"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	wirePrefix                 = core.Prefix
	defaultUpstreamDialTimeout = 2 * time.Second
)

var errResolverNil = errors.New("DNS resolver is nil")

const (
	// DefaultCacheMaxEntries is the default maximum number of persisted wire-cache entries.
	DefaultCacheMaxEntries = core.DefaultCacheMaxEntries
	// DefaultCacheMaxBytes is the default aggregate byte capacity of the wire cache.
	DefaultCacheMaxBytes = core.DefaultCacheMaxBytes
	// MinCacheEntries is the minimum configurable wire-cache entry capacity.
	MinCacheEntries = core.MinCacheEntries
	// MaxCacheEntries is the maximum configurable wire-cache entry capacity.
	MaxCacheEntries = core.MaxCacheEntries
	// MinCacheBytes is the minimum configurable wire-cache byte capacity.
	MinCacheBytes = core.MinCacheBytes
	// MaxCacheBytes is the maximum configurable wire-cache byte capacity.
	MaxCacheBytes = core.MaxCacheBytes
)

// CacheLimits bounds a resolver's wire cache. The zero value uses the default bounds.
type CacheLimits struct{ entries, bytes int }

// NewCacheLimits validates wire-cache bounds. Zero selects the default for that bound.
func NewCacheLimits(entries, bytes int) (CacheLimits, error) {
	if entries == 0 {
		entries = DefaultCacheMaxEntries
	}
	if bytes == 0 {
		bytes = DefaultCacheMaxBytes
	}
	if entries < MinCacheEntries || entries > MaxCacheEntries || bytes < MinCacheBytes || bytes > MaxCacheBytes {
		return CacheLimits{}, errors.New("invalid DNS cache limits")
	}
	return CacheLimits{entries: entries, bytes: bytes}, nil
}

type wireEntry = core.Entry

type wireCache struct {
	mu                   sync.Mutex
	owner                *persist.Owner
	core                 *core.Cache
	now                  func() time.Time
	store                *persist.Store
	maxEntries, maxBytes int
}

type wireStore struct{ db *persist.Store }

func (store wireStore) GetCBOR(key string, value any) (bool, error) {
	if store.db == nil {
		return false, persist.ErrUnavailable
	}
	found, err := store.db.GetCBOR(key, value)
	if err != nil {
		return found, fmt.Errorf("read persisted DNS wire entry: %w", err)
	}
	return found, nil
}

func (store wireStore) DeletePrefix(prefix string) error {
	if store.db == nil {
		return persist.ErrUnavailable
	}
	if err := store.db.DeletePrefix(prefix); err != nil {
		return fmt.Errorf("delete persisted DNS wire entries: %w", err)
	}
	return nil
}

func (store wireStore) SetCBORBounded(key, prefix string, value any, expiry time.Time, entries, bytes int) error {
	if store.db == nil {
		return persist.ErrUnavailable
	}
	if err := store.db.SetCBORBounded(key, prefix, value, expiry, entries, bytes); err != nil {
		return fmt.Errorf("write bounded DNS wire entry: %w", err)
	}
	return nil
}

func newWireCache(store *persist.Store, limits CacheLimits) *wireCache {
	cache := &wireCache{now: time.Now, store: store, maxEntries: DefaultCacheMaxEntries, maxBytes: DefaultCacheMaxBytes}
	if limits != (CacheLimits{}) {
		cache.maxEntries, cache.maxBytes = limits.entries, limits.bytes
	}
	cache.core = cache.newCore(store)
	return cache
}

func newOwnedWireCache(owner *persist.Owner, limits CacheLimits) *wireCache {
	cache := newWireCache(owner.Active(), limits)
	cache.owner = owner
	return cache
}

func (cache *wireCache) newCore(store *persist.Store) *core.Cache {
	var adapter core.Store
	if store != nil {
		adapter = wireStore{db: store}
	}
	return core.NewCache(adapter, core.CacheOptions{
		MaxEntries: cache.maxEntries, MaxBytes: cache.maxBytes, Now: func() time.Time { return cache.now() },
		Report: func(operation string, err error) {
			if errors.Is(err, core.ErrCorrupt) {
				err = persist.ErrCorrupt
			}
			var action persist.Operation
			switch operation {
			case "read":
				action = persist.Read
			case "write":
				action = persist.Write
			case "delete":
				action = persist.Delete
			}
			store.ReportFailure(persist.DNSWire, action, err)
		},
	})
}

func negativeCacheable(err error) bool { return core.NegativeCacheable(err) }

// activeCore pins one store for a lookup and discards the old in-memory view on rotation.
func (cache *wireCache) activeCore() *core.Cache {
	if cache == nil {
		return nil
	}
	if cache.owner == nil {
		return cache.core
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if store := cache.owner.Active(); store != cache.store {
		cache.store, cache.core = store, cache.newCore(store)
	}
	return cache.core
}

func (cache *wireCache) removeName(name string) {
	if c := cache.activeCore(); c != nil {
		c.Invalidate(name)
	}
}

func (cache *wireCache) get(key string, limits ...time.Duration) (*dnsmessage.Message, bool) {
	c := cache.activeCore()
	if c == nil {
		return nil, false
	}
	return c.Get(key, limits...)
}

func (cache *wireCache) put(key string, message *dnsmessage.Message, ttl time.Duration) {
	if c := cache.activeCore(); c != nil {
		c.Put(key, message, ttl)
	}
}

func (r *CachingResolver) dialUpstream(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: defaultUpstreamDialTimeout, Control: r.LoopGuard().Control}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("dial DNS upstream: %w", err)
	}
	return conn, nil
}

func exchangeWire(ctx context.Context, server string, question dnsmessage.Question) (*dnsmessage.Message, error) {
	reply, err := core.Exchange(ctx, server, question, (*CachingResolver)(nil).dialUpstream)
	if err != nil {
		return reply, fmt.Errorf("exchange DNS wire message: %w", err)
	}
	return reply, nil
}

func (r *CachingResolver) dnsCore() *core.Resolver {
	return &core.Resolver{
		Cache: r.wire.activeCore(), Fallback: r.fallback, NegativeTTL: r.negTTL, Dial: r.dialUpstream,
		Plan: func(name string) ([]string, []string) {
			if r.tiers == nil {
				return nil, nil
			}
			preferred, fallback, _ := r.tiers.LookupPlanWithReason(normalizeDomainKey(name))
			return filterDialableDNSServersWithProbe(preferred, r.hasIPv6), filterDialableDNSServersWithProbe(fallback, r.hasIPv6)
		},
		Begin: r.beginDNSAttempt,
		Metric: func(event string) {
			switch event {
			case "request":
				r.metrics.IncDNS()
			case "hit":
				r.metrics.IncDNSCacheHit()
			case "miss":
				r.metrics.IncDNSCacheMiss()
			}
		},
	}
}

// ResolveDNS resolves a wire-format question using the configured server plan and cache.
func (r *CachingResolver) ResolveDNS(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	if r == nil {
		return nil, errResolverNil
	}
	reply, err := r.dnsCore().ResolveDNS(ctx, question)
	if err != nil {
		return reply, fmt.Errorf("resolve DNS question: %w", err)
	}
	return reply, nil
}

func (r *CachingResolver) resolveName(ctx context.Context, name string, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	if r == nil {
		return nil, errResolverNil
	}
	reply, err := r.dnsCore().ResolveName(ctx, name, kind)
	if err != nil {
		return reply, fmt.Errorf("resolve DNS name: %w", err)
	}
	return reply, nil
}

func (r *CachingResolver) lookupWireSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	if r == nil {
		return "", nil, errResolverNil
	}
	cname, records, err := r.dnsCore().LookupSRV(ctx, name)
	if err != nil {
		return cname, records, fmt.Errorf("look up DNS service records: %w", err)
	}
	return cname, records, nil
}

func (r *CachingResolver) lookupWireHost(ctx context.Context, name string) ([]string, error) {
	if r == nil {
		return nil, errResolverNil
	}
	addrs, err := r.dnsCore().LookupHost(ctx, name)
	if err != nil {
		return addrs, fmt.Errorf("look up DNS address records: %w", err)
	}
	return addrs, nil
}

func (r *CachingResolver) lookupWireAddr(ctx context.Context, address string) ([]string, error) {
	if r == nil {
		return nil, errResolverNil
	}
	names, err := r.dnsCore().LookupAddr(ctx, address)
	if err != nil {
		return names, fmt.Errorf("look up DNS pointer records: %w", err)
	}
	return names, nil
}
