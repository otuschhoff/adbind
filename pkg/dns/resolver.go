package dns

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// resolver implements Resolver interface with fallback timing and caching.
type resolver struct {
	wire      *wireCache
	cache     Cache
	hostCache HostCache
	tiers     ServerTierManager
	fallback  time.Duration
	debug     bool
	negTTL    time.Duration
	srvGroup  netutil.Flights
	hostGroup netutil.Flights
	addrGroup netutil.Flights
}

// NewResolver creates a new DNS resolver with caching and fallback timing.
func NewResolver(cache Cache, hostCache HostCache, tiers ServerTierManager, cfg *Config) Resolver {
	return &resolver{
		wire:      newWireCache(persist.Global()),
		cache:     cache,
		hostCache: hostCache,
		tiers:     tiers,
		fallback:  time.Duration(cfg.FallbackWaitMs) * time.Millisecond,
		debug:     cfg.DebugLookups,
		negTTL:    cfg.NegativeTTL,
	}
}

// LookupSRV queries SRV records with fallback timing.
// Preferred servers queried immediately, fallback servers after delay.
func (r *resolver) LookupSRV(ctx context.Context, service string) (string, []*net.SRV, error) {
	if r.wire != nil {
		return r.lookupWireSRV(ctx, service)
	}
	stats.IncDNS()
	// Extract domain from service: _ldap._tcp.dc._msdcs.example.com -> example.com
	domain := extractDomainFromService(service)

	// Check cache first
	cacheKey := service
	if records, isNegative, isExpired := r.cache.Get(cacheKey); !isExpired {
		if isNegative {
			stats.IncDNSCacheHit()
			return "", nil, &net.DNSError{
				Err:        "no such host",
				IsNotFound: true,
				Name:       service,
			}
		}
		if records != nil {
			stats.IncDNSCacheHit()
			return "", records, nil
		}
	}
	stats.IncDNSCacheMiss()

	// Use singleflight to deduplicate concurrent requests
	result, err, shared := r.srvGroup.Do(ctx, cacheKey, func(ctx context.Context) (interface{}, error) {
		// Get server tiers with reason
		preferred, fallback, planReason := r.tiers.LookupPlanWithReason(domain)

		// Query preferred tier
		if r.debug {
			logging.Infof("[DNS-LOOKUP] SRV query: %s (domain=%s)", service, domain)
			logging.Infof("[DNS-LOOKUP]   Preferred: %v (%s)", preferred, planReason.PreferredReason)
			if len(fallback) > 0 {
				logging.Infof("[DNS-LOOKUP]   Fallback: %v (%s)", fallback, planReason.FallbackReason)
			}
		}

		cname, records, err := r.lookupSRVWithServers(ctx, service, preferred)
		if err == nil && records != nil {
			r.cache.Set(cacheKey, records, 1*time.Hour) // Cache positive result for 1 hour
			return []interface{}{cname, records}, nil
		}

		// Preferred tier exhausted or timed out, try fallback after delay
		if len(fallback) > 0 {
			if r.debug {
				logging.Infof("[DNS-LOOKUP] SRV fallback triggered after %v: %s", r.fallback, service)
			}

			select {
			case <-time.After(r.fallback):
				// Fallback delay elapsed, try fallback servers
			case <-ctx.Done():
				// Context cancelled
				return nil, ctx.Err()
			}

			if r.debug {
				logging.Infof("[DNS-LOOKUP] SRV fallback query: %s (fallback servers: %v)", service, fallback)
			}

			cname, records, err = r.lookupSRVWithServers(ctx, service, fallback)
			if err == nil && records != nil {
				r.cache.Set(cacheKey, records, 1*time.Hour)
				return []interface{}{cname, records}, nil
			}
		}

		// Both tiers failed or timed out, cache negative result
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if negativeCacheable(err) {
			r.cache.SetNegative(cacheKey, r.negTTL)
		}

		if err == nil {
			err = &net.DNSError{
				Err:        "no such host",
				IsNotFound: true,
				Name:       service,
			}
		}
		return nil, err
	})

	if r.debug && shared {
		logging.Infof("[DNS-LOOKUP] SRV reused in-flight request for %s", service)
	}

	if err != nil {
		return "", nil, err
	}

	// Extract cname and records from result
	if result != nil {
		if resultSlice, ok := result.([]interface{}); ok && len(resultSlice) == 2 {
			cname := ""
			if cnameStr, ok := resultSlice[0].(string); ok {
				cname = cnameStr
			}
			if records, ok := resultSlice[1].([]*net.SRV); ok {
				return cname, records, nil
			}
		}
	}

	return "", nil, &net.DNSError{
		Err:        "no such host",
		IsNotFound: true,
		Name:       service,
	}
}

// LookupHost queries A/AAAA records with fallback timing.
func (r *resolver) LookupHost(ctx context.Context, hostname string) ([]string, error) {
	if r.wire != nil {
		return r.lookupWireHost(ctx, hostname)
	}
	stats.IncDNS()
	// Extract domain
	domain := extractDomainFromHostname(hostname)

	// Check cache
	if addresses, isNegative, isExpired := r.hostCache.Get(hostname); !isExpired {
		if isNegative {
			stats.IncDNSCacheHit()
			return nil, &net.DNSError{
				Err:        "no such host",
				IsNotFound: true,
				Name:       hostname,
			}
		}
		if addresses != nil {
			stats.IncDNSCacheHit()
			return addresses, nil
		}
	}
	stats.IncDNSCacheMiss()

	// Use singleflight to deduplicate concurrent requests
	result, err, shared := r.hostGroup.Do(ctx, hostname, func(ctx context.Context) (interface{}, error) {
		// Get server tiers with reason
		preferred, fallback, planReason := r.tiers.LookupPlanWithReason(domain)

		if r.debug {
			logging.Infof("[DNS-LOOKUP] A/AAAA query: %s (domain=%s)", hostname, domain)
			logging.Infof("[DNS-LOOKUP]   Preferred: %v (%s)", preferred, planReason.PreferredReason)
			if len(fallback) > 0 {
				logging.Infof("[DNS-LOOKUP]   Fallback: %v (%s)", fallback, planReason.FallbackReason)
			}
		}

		addresses, err := r.lookupHostWithServers(ctx, hostname, preferred)
		if err == nil && addresses != nil {
			r.hostCache.Set(hostname, addresses, 1*time.Hour)
			return addresses, nil
		}

		// Preferred exhausted, try fallback
		if len(fallback) > 0 {
			if r.debug {
				logging.Infof("[DNS-LOOKUP] A/AAAA fallback triggered after %v: %s", r.fallback, hostname)
			}

			select {
			case <-time.After(r.fallback):
			case <-ctx.Done():
				return nil, ctx.Err()
			}

			if r.debug {
				logging.Infof("[DNS-LOOKUP] A/AAAA fallback query: %s (fallback servers: %v)", hostname, fallback)
			}

			addresses, err = r.lookupHostWithServers(ctx, hostname, fallback)
			if err == nil && addresses != nil {
				r.hostCache.Set(hostname, addresses, 1*time.Hour)
				return addresses, nil
			}
		}

		// Both tiers failed, cache negative result
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if negativeCacheable(err) {
			r.hostCache.SetNegative(hostname, r.negTTL)
		}

		if err == nil {
			err = &net.DNSError{
				Err:        "no such host",
				IsNotFound: true,
				Name:       hostname,
			}
		}
		return nil, err
	})

	if r.debug && shared {
		logging.Infof("[DNS-LOOKUP] A/AAAA reused in-flight request for %s", hostname)
	}

	if err != nil {
		return nil, err
	}

	if addresses, ok := result.([]string); ok {
		return addresses, nil
	}

	return nil, &net.DNSError{
		Err:        "no such host",
		IsNotFound: true,
		Name:       hostname,
	}
}

// LookupAddr queries PTR records with fallback timing.
func (r *resolver) LookupAddr(ctx context.Context, ipAddr string) ([]string, error) {
	if r.wire != nil {
		return r.lookupWireAddr(ctx, ipAddr)
	}
	stats.IncDNS()
	// Use singleflight to deduplicate concurrent requests
	result, err, shared := r.addrGroup.Do(ctx, ipAddr, func(ctx context.Context) (interface{}, error) {
		// PTR queries use the same servers as regular queries
		domain := ""

		// Get server tiers with reason
		preferred, fallback, planReason := r.tiers.LookupPlanWithReason(domain)

		if r.debug {
			logging.Infof("[DNS-LOOKUP] PTR query: %s", ipAddr)
			logging.Infof("[DNS-LOOKUP]   Preferred: %v (%s)", preferred, planReason.PreferredReason)
			if len(fallback) > 0 {
				logging.Infof("[DNS-LOOKUP]   Fallback: %v (%s)", fallback, planReason.FallbackReason)
			}
		}

		names, err := r.lookupAddrWithServers(ctx, ipAddr, preferred)
		if err == nil && names != nil {
			return names, nil
		}

		// Preferred exhausted, try fallback
		if len(fallback) > 0 {
			if r.debug {
				logging.Infof("[DNS-LOOKUP] PTR fallback triggered after %v: %s", r.fallback, ipAddr)
			}

			select {
			case <-time.After(r.fallback):
			case <-ctx.Done():
				return nil, ctx.Err()
			}

			if r.debug {
				logging.Infof("[DNS-LOOKUP] PTR fallback query: %s (fallback servers: %v)", ipAddr, fallback)
			}

			names, err = r.lookupAddrWithServers(ctx, ipAddr, fallback)
			if err == nil && names != nil {
				return names, nil
			}
		}

		if err == nil {
			err = &net.DNSError{
				Err:        "no such host",
				IsNotFound: true,
				Name:       ipAddr,
			}
		}
		return nil, err
	})

	if r.debug && shared {
		logging.Infof("[DNS-LOOKUP] PTR reused in-flight request for %s", ipAddr)
	}

	if err != nil {
		return nil, err
	}

	if names, ok := result.([]string); ok {
		return names, nil
	}

	return nil, &net.DNSError{
		Err:        "no such host",
		IsNotFound: true,
		Name:       ipAddr,
	}
}

// extractDomainFromService keeps the full SRV name for suffix matching.
func extractDomainFromService(service string) string {
	return normalizeDomainKey(service)
}

func negativeCacheable(err error) bool {
	if err == nil {
		return false
	}
	if aggregate, ok := err.(interface{ Unwrap() []error }); ok {
		causes := aggregate.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !negativeCacheable(cause) {
				return false
			}
		}
		return true
	}
	if dnsErr, ok := err.(*net.DNSError); ok {
		return dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary
	}
	if cause := errors.Unwrap(err); cause != nil {
		return negativeCacheable(cause)
	}
	return false
}

// extractDomainFromHostname keeps the full hostname for suffix matching.
func extractDomainFromHostname(hostname string) string {
	return normalizeDomainKey(hostname)
}

var (
	LookupTimeout = defaultLookupTimeout
	FallbackWait  = defaultFallbackWait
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
