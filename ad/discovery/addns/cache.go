package addns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnscache"
	"github.com/otuschhoff/adbind/ad/internal/dnsclient"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/observe"
)

// CacheOptions bounds the memory-only discovery cache. Zero selects the
// existing discovery defaults: 4096 entries and 16 MiB encoded wire/key bytes.
// The cache is private to this adapter; it never changes Client's direct DNS
// API, qualification policy or callbacks.
type CacheOptions struct {
	MaxEntries, MaxBytes int
}

type cachedResolver struct {
	mu      sync.Mutex
	closed  bool
	active  int
	cache   *dnscache.Cache
	calls   *flight.Group
	changed chan struct{}
}

// NewCached borrows a DNS owner and owns bounded discovery question caching
// and shared producers. Close the adapter before closing its borrowed client.
// Concurrent equivalent host/SRV calls share a finite producer (five seconds
// by default, or the calling AD read profile); at most 32 callers are admitted.
// A canceled waiter does not cancel other waiters.
// Existing New remains cache-free.
func NewCached(client *addns.Client, options CacheOptions) (*Resolver, error) {
	return newCached(client, options, time.Now)
}

func newCached(client *addns.Client, options CacheOptions, now func() time.Time) (*Resolver, error) {
	if client == nil {
		return nil, errors.New("explicit AD DNS owner required")
	}
	entries, bytes := options.MaxEntries, options.MaxBytes
	if entries == 0 {
		entries = dnsclient.DefaultCacheMaxEntries
	}
	if bytes == 0 {
		bytes = dnsclient.DefaultCacheMaxBytes
	}
	if entries < dnsclient.MinCacheEntries || entries > dnsclient.MaxCacheEntries ||
		bytes < dnsclient.MinCacheBytes || bytes > dnsclient.MaxCacheBytes {
		return nil, fmt.Errorf("%w: discovery cache limits outside supported bounds", dns.ErrInvalidOptions)
	}
	resolver := &Resolver{client: client, cached: &cachedResolver{calls: flight.New(
		// Existing leaf operation traces belong to actual producers. Waiters
		// are already timed by discovery.locate; no duplicate wire forwarding.
		observe.Hooks{}), changed: make(chan struct{})}}
	resolver.cached.cache = dnscache.New(entries, bytes, now, func(generation uint64, at time.Time) bool {
		snapshot := client.Snapshot()
		top := snapshot.Topology
		if snapshot.Closed || top.Generation != generation || generation == 0 || !at.Before(top.NextRefresh) ||
			len(top.Servers) == 0 {
			return false
		}
		for _, server := range top.Servers {
			if !at.Before(server.Expires) {
				return false
			}
		}
		return true
	})
	return resolver, nil
}

type cachedResult struct {
	addresses []string
	records   []*net.SRV
	canonical string
	deps      *dnscache.Dependencies
}

func (resolver *Resolver) lookupCached(ctx context.Context, name string, srv bool) (cachedResult, error) {
	if ctx == nil {
		return cachedResult{}, errors.New("DNS context is nil")
	}
	if err := ctx.Err(); err != nil {
		return cachedResult{}, err //nolint:wrapcheck // Preserve the caller's exact context error.
	}
	cache := resolver.cached
	if err := cache.admit(); err != nil {
		return cachedResult{}, err
	}
	defer cache.release()

	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	key := name + "|" + strconv.FormatBool(srv) + "|" + strconv.FormatUint(cache.cache.Revision(), 10)
	result, err, _ := cache.calls.Do(ctx, key, func(work context.Context) (any, error) {
		return resolver.produceCached(work, name, srv)
	})
	var answer cachedResult
	if result != nil {
		var ok bool
		answer, ok = result.(cachedResult)
		if !ok {
			return cachedResult{}, errors.Join(fmt.Errorf("unexpected discovery cache result type %T", result), err)
		}
		answer.deps.CopyTo(ctx)
	}
	return answer, err //nolint:wrapcheck // Preserve typed ADDNS receipts and flight cancellation.
}

func (cache *cachedResolver) admit() error {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.closed {
		return dns.ErrClosed
	}
	if cache.active >= dns.DefaultMaxOperations {
		return dns.ErrCapacity
	}
	cache.active++
	return nil
}

func (cache *cachedResolver) release() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.active--
	if cache.closed {
		close(cache.changed)
		cache.changed = make(chan struct{})
	}
}

func (resolver *Resolver) produceCached(work context.Context, name string, srv bool) (cachedResult, error) {
	deps := &dnscache.Dependencies{}
	work = dnscache.WithCache(dnscache.WithDependencies(work, deps), resolver.cached.cache)
	work, pending := dnscache.WithTransaction(work)
	answer := cachedResult{deps: deps}
	var err error
	if srv {
		answer.canonical, answer.records, err = resolver.lookupSRV(work, name)
	} else {
		answer.addresses, err = resolver.lookupHost(work, name)
	}
	absent := errors.Is(err, dns.ErrNotFound) || errors.Is(err, dns.ErrNoData)
	pending.Finish(work.Err() == nil && (err == nil || absent))
	// Shared negative results carry absence, not an owner-bound diagnostic receipt.
	if absent {
		if receipt, ok := errors.AsType[*addns.ResolutionError](err); ok {
			err = receipt.Unwrap()
			if srv {
				err = errors.Join(err, &net.DNSError{Name: name, Err: "DNS data absent", IsNotFound: true})
			}
		}
	}
	return answer, err
}

func cloneRecords(records []*net.SRV) []*net.SRV {
	result := make([]*net.SRV, len(records))
	for i, record := range records {
		if record != nil {
			cloned := *record
			result[i] = &cloned
		}
	}
	return result
}

// Close cancels/joins cache producers and discards retained answers. It does
// not close the borrowed DNS client. Later Close may finish a timed-out drain.
func (resolver *Resolver) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("discovery cache cleanup context is nil")
	}
	if resolver.cached == nil {
		return nil
	}
	resolver.cached.mu.Lock()
	resolver.cached.closed = true
	resolver.cached.mu.Unlock()
	resolver.cached.cache.Close()
	if err := resolver.cached.calls.Close(ctx); err != nil {
		return err //nolint:wrapcheck // Keep the drain's exact context error on retryable close.
	}
	for {
		resolver.cached.mu.Lock()
		active, changed := resolver.cached.active, resolver.cached.changed
		resolver.cached.mu.Unlock()
		if active == 0 {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err() //nolint:wrapcheck // Keep the same cancellation contract while draining callers.
		}
	}
}
