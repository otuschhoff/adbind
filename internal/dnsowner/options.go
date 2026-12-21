// Package dnsowner owns the daemon DNS tier plan and wire cache.
package dnsowner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/discovery"
)

// Cache and discovery error classifications.
var (
	ErrCorrupt  = errors.New("corrupt DNS wire cache entry")
	ErrNotFound = discovery.ErrNotFound
)

// NegativeCacheable requires every aggregate cause to establish absence;
// temporary, timed-out and mixed transport failures cannot retire routes.
func NegativeCacheable(err error) bool {
	if aggregate, ok := err.(interface{ Unwrap() []error }); ok {
		causes := aggregate.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !NegativeCacheable(cause) {
				return false
			}
		}
		return true
	}
	//nolint:errorlint // Match only this node; errors.As would bypass mixed-aggregate checks below wrappers.
	if dnsErr, ok := err.(*net.DNSError); ok {
		return dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary
	}
	if cause := errors.Unwrap(err); cause != nil {
		return NegativeCacheable(cause)
	}
	return errors.Is(err, ErrNotFound)
}

// Store is the optional persistence boundary for wire cache entries.
type Store interface {
	GetCBOR(string, any) (bool, error)
	DeletePrefix(string) error
	SetCBORBounded(string, string, any, time.Time, int, int) error
}

// CacheOptions sets retention bounds, clock, and error reporting.
type CacheOptions struct {
	MaxEntries, MaxBytes int
	Now                  func() time.Time
	Report               func(string, error)
}

// Dial opens one connection to the selected DNS endpoint.
type Dial func(context.Context, string, string) (net.Conn, error)

// Resolver queries the configured server plan and optionally caches responses.
type Resolver struct {
	Cache       *Cache
	Plan        func(string) ([]string, []string)
	Begin       func(string, string) (func(error), bool)
	Metric      func(string)
	Dial        Dial
	Fallback    time.Duration
	NegativeTTL time.Duration
}

func (r *Resolver) metric(event string) {
	if r.Metric != nil {
		r.Metric(event)
	}
}

func (r *Resolver) beginAttempt(name, server string) (func(error), bool) {
	if r.Begin != nil {
		return r.Begin(name, server)
	}
	return func(error) {}, true
}

func (cache *Cache) reportError(operation string, err error) {
	if cache.report != nil {
		cache.report(operation, err)
	}
}

// Close cancels and waits for outstanding cache producers.
func (cache *Cache) Close(ctx context.Context) error {
	if cache == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := cache.flights.Close(ctx); err != nil {
		return fmt.Errorf("close dns cache producers: %w", err)
	}
	return nil
}

// Snapshot reports the current in-memory entry count and retained bytes.
func (cache *Cache) Snapshot() (int, int) {
	if cache == nil {
		return 0, 0
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return len(cache.entries), cache.bytes
}

// Clear discards retained memory and prevents older producers publishing it.
// Memory-only users do not install a Store.
func (cache *Cache) Clear() {
	if cache == nil {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.epoch++
	clear(cache.entries)
	cache.bytes = 0
}

// SetLimits replaces the bounds applied to subsequent cache writes.
func (cache *Cache) SetLimits(entries, bytes int) error {
	if cache == nil {
		return errors.New("DNS cache is nil")
	}
	if entries < MinCacheEntries || entries > MaxCacheEntries || bytes < MinCacheBytes || bytes > MaxCacheBytes {
		return errors.New("invalid DNS cache limits")
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.maxEntries, cache.maxBytes = entries, bytes
	return nil
}

func ensureTrailingDot(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}
