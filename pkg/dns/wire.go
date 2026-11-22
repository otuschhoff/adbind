package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	core "github.com/otuschhoff/adbind/ad/compat/dns"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const wirePrefix = core.Prefix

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

type wireLimits struct{ entries, bytes int }

var configuredWireLimits atomic.Pointer[wireLimits]

// ConfigureCacheLimits sets bounded wire-cache entry and byte capacities for subsequently created caches.
func ConfigureCacheLimits(entries, bytes int) error {
	if entries == 0 {
		entries = DefaultCacheMaxEntries
	}
	if bytes == 0 {
		bytes = DefaultCacheMaxBytes
	}
	if entries < MinCacheEntries || entries > MaxCacheEntries || bytes < MinCacheBytes || bytes > MaxCacheBytes {
		return fmt.Errorf("invalid DNS cache limits")
	}
	configuredWireLimits.Store(&wireLimits{entries, bytes})
	return nil
}

type wireEntry = core.Entry

type wireCache struct {
	core                 *core.Cache
	now                  func() time.Time
	store                *persist.Store
	maxEntries, maxBytes int
}

type wireStore struct{ cache *wireCache }

func (store wireStore) GetJSON(key string, value any) (bool, error) {
	return store.cache.store.GetJSON(key, value)
}

func (store wireStore) DeletePrefix(prefix string) error {
	return store.cache.store.DeletePrefix(prefix)
}

func (store wireStore) SetJSONBounded(key, prefix string, value any, expiry time.Time, entries, bytes int) error {
	return store.cache.store.SetJSONBounded(key, prefix, value, expiry, entries, bytes)
}

func newWireCache(store *persist.Store) *wireCache {
	cache := &wireCache{now: time.Now, store: store, maxEntries: DefaultCacheMaxEntries, maxBytes: DefaultCacheMaxBytes}
	if limits := configuredWireLimits.Load(); limits != nil {
		cache.maxEntries, cache.maxBytes = limits.entries, limits.bytes
	}
	var adapter core.Store
	if store != nil {
		adapter = wireStore{cache}
	}
	cache.core = core.NewCache(adapter, core.CacheOptions{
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
			persist.ReportFailure(persist.DNSWire, action, err)
		},
	})
	return cache
}

func wireKey(name string, kind dnsmessage.Type) string { return core.Key(name, kind) }
func wireTTL(message *dnsmessage.Message, limit time.Duration) time.Duration {
	return core.TTL(message, limit)
}

func negativeCacheable(err error) bool          { return core.NegativeCacheable(err) }
func (cache *wireCache) removeName(name string) { cache.core.Invalidate(name) }
func (cache *wireCache) get(key string, limits ...time.Duration) (*dnsmessage.Message, bool) {
	return cache.core.Get(key, limits...)
}

func (cache *wireCache) put(key string, message *dnsmessage.Message, ttl time.Duration, generation ...uint64) {
	cache.core.Put(key, message, ttl, generation...)
}

func guardedDNSDial(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 2 * time.Second, Control: netutil.GuardLocalProxyDial}
	return dialer.DialContext(ctx, network, address)
}

func exchangeWire(ctx context.Context, server string, question dnsmessage.Question) (*dnsmessage.Message, error) {
	return core.Exchange(ctx, server, question, guardedDNSDial)
}

func (r *resolver) dnsCore() *core.Resolver {
	return &core.Resolver{
		Cache: r.wire.core, Fallback: r.fallback, NegativeTTL: r.negTTL, Dial: guardedDNSDial,
		Plan: func(name string) ([]string, []string) {
			preferred, fallback, _ := r.tiers.LookupPlanWithReason(normalizeDomainKey(name))
			return filterDialableDNSServers(preferred), filterDialableDNSServers(fallback)
		},
		Begin: beginDNSAttempt,
		Metric: func(event string) {
			switch event {
			case "request":
				stats.IncDNS()
			case "hit":
				stats.IncDNSCacheHit()
			case "miss":
				stats.IncDNSCacheMiss()
			}
		},
	}
}

func (r *resolver) ResolveDNS(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	return r.dnsCore().ResolveDNS(ctx, question)
}

func (r *resolver) resolveName(ctx context.Context, name string, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	return r.dnsCore().ResolveName(ctx, name, kind)
}

func (r *resolver) lookupWireSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	return r.dnsCore().LookupSRV(ctx, name)
}

func (r *resolver) lookupWireHost(ctx context.Context, name string) ([]string, error) {
	return r.dnsCore().LookupHost(ctx, name)
}

func (r *resolver) lookupWireAddr(ctx context.Context, address string) ([]string, error) {
	return r.dnsCore().LookupAddr(ctx, address)
}
