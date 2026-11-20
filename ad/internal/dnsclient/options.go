package dnsclient

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
)

var (
	ErrCorrupt  = errors.New("corrupt DNS wire cache entry")
	ErrNotFound = errors.New("no discovery candidates")
)

// NegativeCacheable requires every aggregate cause to establish absence;
// temporary, timed-out and mixed transport failures cannot retire routes.
func NegativeCacheable(err error) bool {
	if err == ErrNotFound {
		return true
	}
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
	if dnsErr, ok := err.(*net.DNSError); ok {
		return dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary
	}
	if cause := errors.Unwrap(err); cause != nil {
		return NegativeCacheable(cause)
	}
	return false
}

type Store interface {
	GetJSON(string, any) (bool, error)
	DeletePrefix(string) error
	SetJSONBounded(string, string, any, time.Time, int, int) error
}

type CacheOptions struct {
	MaxEntries, MaxBytes int
	Now                  func() time.Time
	Report               func(string, error)
}

type Dial func(context.Context, string, string) (net.Conn, error)

type Resolver struct {
	Cache       *Cache
	Plan        func(string) ([]string, []string)
	Begin       func(string, string) (func(error), bool)
	Metric      func(string)
	Dial        Dial
	Fallback    time.Duration
	NegativeTTL time.Duration
	Hooks       observe.Hooks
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

func (cache *Cache) Close(ctx context.Context) error {
	return cache.flights.Close(ctx)
}

func (cache *Cache) Snapshot() (entries, bytes int) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return len(cache.entries), cache.bytes
}

// Clear discards retained memory and prevents older producers publishing it.
// Memory-only users do not install a Store.
func (cache *Cache) Clear() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.epoch++
	clear(cache.entries)
	cache.bytes = 0
}

func (cache *Cache) SetLimits(entries, bytes int) error {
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

func Endpoint(server, port string) string {
	server = strings.TrimSpace(server)
	if host, actual, err := net.SplitHostPort(server); err == nil {
		if actual != "" {
			port = actual
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	return net.JoinHostPort(strings.Trim(server, "[]"), port)
}
