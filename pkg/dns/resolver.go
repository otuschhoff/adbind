package dns

import (
	"context"
	"fmt"
	"github.com/otuschhoff/adbind/pkg/logging"
	"net"
	"strings"
	"time"
)

// resolver implements Resolver interface with fallback timing and caching.
type resolver struct {
	cache     Cache
	hostCache HostCache
	tiers     ServerTierManager
	fallback  time.Duration
	debug     bool
	negTTL    time.Duration
}

// NewResolver creates a new DNS resolver with caching and fallback timing.
func NewResolver(cache Cache, hostCache HostCache, tiers ServerTierManager, cfg *Config) Resolver {
	return &resolver{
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
	// Extract domain from service: _ldap._tcp.dc._msdcs.example.com -> example.com
	domain := extractDomainFromService(service)

	// Check cache first
	cacheKey := service
	if records, isNegative, isExpired := r.cache.Get(cacheKey); !isExpired {
		if isNegative {
			return "", nil, &net.DNSError{
				Err:        "no such host",
				IsNotFound: true,
				Name:       service,
			}
		}
		if records != nil {
			return "", records, nil
		}
	}

	// Get server tiers
	preferred, fallback := r.tiers.LookupPlan(domain)

	// Query preferred tier
	if r.debug {
		logging.Infof("[DNS-LOOKUP] SRV query: %s (preferred servers: %v)", service, preferred)
	}

	cname, records, err := r.lookupSRVWithServers(ctx, service, preferred)
	if err == nil && records != nil {
		r.cache.Set(cacheKey, records, 1*time.Hour) // Cache positive result for 1 hour
		return cname, records, nil
	}

	// Preferred tier exhausted or timed out, try fallback after delay
	if len(fallback) > 0 && r.fallback > 0 {
		if r.debug {
			logging.Infof("[DNS-LOOKUP] SRV fallback triggered after %v: %s", r.fallback, service)
		}

		select {
		case <-time.After(r.fallback):
			// Fallback delay elapsed, try fallback servers
		case <-ctx.Done():
			// Context cancelled
			r.cache.SetNegative(cacheKey, r.negTTL)
			return "", nil, ctx.Err()
		}

		if r.debug {
			logging.Infof("[DNS-LOOKUP] SRV fallback query: %s (fallback servers: %v)", service, fallback)
		}

		cname, records, err = r.lookupSRVWithServers(ctx, service, fallback)
		if err == nil && records != nil {
			r.cache.Set(cacheKey, records, 1*time.Hour)
			return cname, records, nil
		}
	}

	// Both tiers failed or timed out, cache negative result
	r.cache.SetNegative(cacheKey, r.negTTL)

	if err == nil {
		err = &net.DNSError{
			Err:        "no such host",
			IsNotFound: true,
			Name:       service,
		}
	}
	return "", nil, err
}

// LookupHost queries A/AAAA records with fallback timing.
func (r *resolver) LookupHost(ctx context.Context, hostname string) ([]string, error) {
	// Extract domain
	domain := extractDomainFromHostname(hostname)

	// Check cache
	if addresses, isNegative, isExpired := r.hostCache.Get(hostname); !isExpired {
		if isNegative {
			return nil, &net.DNSError{
				Err:        "no such host",
				IsNotFound: true,
				Name:       hostname,
			}
		}
		if addresses != nil {
			return addresses, nil
		}
	}

	// Get server tiers
	preferred, fallback := r.tiers.LookupPlan(domain)

	if r.debug {
		logging.Infof("[DNS-LOOKUP] A/AAAA query: %s (preferred servers: %v)", hostname, preferred)
	}

	addresses, err := r.lookupHostWithServers(ctx, hostname, preferred)
	if err == nil && addresses != nil {
		r.hostCache.Set(hostname, addresses, 1*time.Hour)
		return addresses, nil
	}

	// Preferred exhausted, try fallback
	if len(fallback) > 0 && r.fallback > 0 {
		if r.debug {
			logging.Infof("[DNS-LOOKUP] A/AAAA fallback triggered after %v: %s", r.fallback, hostname)
		}

		select {
		case <-time.After(r.fallback):
		case <-ctx.Done():
			r.hostCache.SetNegative(hostname, r.negTTL)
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
	r.hostCache.SetNegative(hostname, r.negTTL)

	if err == nil {
		err = &net.DNSError{
			Err:        "no such host",
			IsNotFound: true,
			Name:       hostname,
		}
	}
	return nil, err
}

// LookupAddr queries PTR records with fallback timing.
func (r *resolver) LookupAddr(ctx context.Context, ipAddr string) ([]string, error) {
	// PTR queries use the same servers as regular queries
	domain := ""

	// Get server tiers
	preferred, fallback := r.tiers.LookupPlan(domain)

	if r.debug {
		logging.Infof("[DNS-LOOKUP] PTR query: %s (preferred servers: %v)", ipAddr, preferred)
	}

	names, err := r.lookupAddrWithServers(ctx, ipAddr, preferred)
	if err == nil && names != nil {
		return names, nil
	}

	// Preferred exhausted, try fallback
	if len(fallback) > 0 && r.fallback > 0 {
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
}

// lookupSRVWithServers queries SRV records from explicit servers.
func (r *resolver) lookupSRVWithServers(ctx context.Context, service string, servers []string) (string, []*net.SRV, error) {
	if len(servers) == 0 {
		return "", nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers
	resultCh := make(chan interface{}, len(servers))

	for _, server := range servers {
		go func(s string) {
			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					d := net.Dialer{Timeout: 2 * time.Second}
					return d.DialContext(ctx, "udp", s+":53")
				},
			}
			cname, records, err := resolver.LookupSRV(ctx, "", "", service)
			if err == nil {
				resultCh <- struct {
					cname   string
					records []*net.SRV
				}{cname, records}
			}
		}(server)
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	for i := 0; i < len(servers); i++ {
		select {
		case result := <-resultCh:
			if res, ok := result.(struct {
				cname   string
				records []*net.SRV
			}); ok {
				return res.cname, res.records, nil
			}
		case <-timeout:
			if r.debug {
				logging.Infof("[DNS-LOOKUP] SRV query timeout: %s", service)
			}
			return "", nil, fmt.Errorf("SRV lookup timeout")
		case <-ctx.Done():
			return "", nil, ctx.Err()
		}
	}

	return "", nil, fmt.Errorf("no servers responded")
}

// lookupHostWithServers queries A/AAAA records from explicit servers.
func (r *resolver) lookupHostWithServers(ctx context.Context, hostname string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers
	resultCh := make(chan interface{}, len(servers))

	for _, server := range servers {
		go func(s string) {
			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					d := net.Dialer{Timeout: 2 * time.Second}
					return d.DialContext(ctx, "udp", s+":53")
				},
			}
			addresses, err := resolver.LookupHost(ctx, hostname)
			if err == nil {
				resultCh <- addresses
			}
		}(server)
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	for i := 0; i < len(servers); i++ {
		select {
		case result := <-resultCh:
			if addrs, ok := result.([]string); ok {
				return addrs, nil
			}
		case <-timeout:
			if r.debug {
				logging.Infof("[DNS-LOOKUP] A/AAAA query timeout: %s", hostname)
			}
			return nil, fmt.Errorf("host lookup timeout")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	return nil, fmt.Errorf("no servers responded")
}

// lookupAddrWithServers queries PTR records from explicit servers.
func (r *resolver) lookupAddrWithServers(ctx context.Context, ipAddr string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers
	resultCh := make(chan interface{}, len(servers))

	for _, server := range servers {
		go func(s string) {
			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					d := net.Dialer{Timeout: 2 * time.Second}
					return d.DialContext(ctx, "udp", s+":53")
				},
			}
			names, err := resolver.LookupAddr(ctx, ipAddr)
			if err == nil {
				resultCh <- names
			}
		}(server)
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	for i := 0; i < len(servers); i++ {
		select {
		case result := <-resultCh:
			if names, ok := result.([]string); ok {
				return names, nil
			}
		case <-timeout:
			if r.debug {
				logging.Infof("[DNS-LOOKUP] PTR query timeout: %s", ipAddr)
			}
			return nil, fmt.Errorf("PTR lookup timeout")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	return nil, fmt.Errorf("no servers responded")
}

// extractDomainFromService extracts domain from SRV service string.
// E.g., "_ldap._tcp.dc._msdcs.example.com" -> "example.com"
func extractDomainFromService(service string) string {
	parts := strings.Split(service, ".")
	if len(parts) > 2 {
		// Return last two parts (domain.tld)
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return service
}

// extractDomainFromHostname extracts domain from hostname.
// E.g., "dc1.example.com" -> "example.com"
func extractDomainFromHostname(hostname string) string {
	parts := strings.Split(hostname, ".")
	if len(parts) > 1 {
		// Return last two parts (domain.tld)
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return hostname
}
