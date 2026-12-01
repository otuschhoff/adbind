// Package dnsclient implements the compatibility DNS resolver and cache.
package dnsclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
)

// Cache and discovery error classifications.
var (
	ErrCorrupt  = errors.New("corrupt DNS wire cache entry")
	ErrNotFound = errors.New("no discovery candidates")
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

// CacheOptions sets retention bounds and clock.
type CacheOptions struct {
	MaxEntries, MaxBytes int
	Now                  func() time.Time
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

// Close cancels and waits for outstanding cache producers.
func (cache *Cache) Close(ctx context.Context) error {
	if err := cache.flights.Close(ctx); err != nil {
		return fmt.Errorf("close dns cache producers: %w", err)
	}
	return nil
}

func ensureTrailingDot(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// Endpoint applies the default port unless the server supplies its own.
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
