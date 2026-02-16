package dns

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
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

// NewResolverWithOptions creates a fully initialized DNS resolver with default components.
// This is a convenience factory that creates all necessary components (cache, caches, tier manager)
// and returns a ready-to-use Resolver interface.
func NewResolverWithOptions(opts ResolverOptions) Resolver {
	// Create caches
	srvCache := NewMemoryCache(opts.NegativeTTL)
	hostCache := NewMemoryHostCache(opts.NegativeTTL)

	// Create server tier manager
	tierManager := NewServerTierManager(opts.FallbackWait)
	tierManager.SetDebug(opts.DebugManager)

	// Load OS DNS servers
	osServers := loadOSDNSServersFromResolvConf()
	tierManager.SetOSServers(osServers)

	// Create config for resolver
	cfg := &Config{
		NegativeTTL:    opts.NegativeTTL,
		FallbackWaitMs: int(opts.FallbackWait.Milliseconds()),
		DebugCache:     opts.DebugCache,
		DebugLookups:   opts.DebugLookups,
		PrimaryDomain:  opts.PrimaryDomain,
	}

	return NewResolver(srvCache, hostCache, tierManager, cfg)
}

// ============================================================================
// Singleton DNS Resolver (thread-safe)
// ============================================================================

var (
	globalResolver Resolver
	initOnce       sync.Once
)

// InitializeGlobalResolver sets up the singleton DNS resolver for the entire application.
// This should be called exactly once during application startup with configuration.
// Subsequent calls are safe (no-op) but only the first call's config is used.
func InitializeGlobalResolver(opts ResolverOptions) {
	initOnce.Do(func() {
		globalResolver = NewResolverWithOptions(opts)
	})
}

// GetResolver returns the singleton DNS resolver instance.
// InitializeGlobalResolver must be called before first use.
func GetResolver() Resolver {
	if globalResolver == nil {
		panic("DNS resolver not initialized: call InitializeGlobalResolver() during startup")
	}
	return globalResolver
}

// GetServerTierManager returns the ServerTierManager from the resolver.
// This allows external code to configure DNS servers after initialization.
func (r *resolver) GetServerTierManager() ServerTierManager {
	return r.tiers
}

// loadOSDNSServersFromResolvConf reads OS resolver configuration from /etc/resolv.conf.
// This is duplicated from dcrouter to avoid circular dependency.
func loadOSDNSServersFromResolvConf() []string {
	file, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer file.Close()

	servers := []string{}
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			addr := fields[1]
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			servers = append(servers, addr)
		}
	}
	return servers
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

	// Race queries to all servers with timing and server tracking
	type srvResult struct {
		server  string
		cname   string
		records []*net.SRV
		err     error
		duration time.Duration
	}

	resultCh := make(chan srvResult, len(servers))
	if r.debug {
		logging.Infof("[DNS-LOOKUP] SRV query %s: sending to %d servers: %v", service, len(servers), servers)
	}

	startTime := time.Now()
	for _, server := range servers {
		go func(s string) {
			queryStart := time.Now()
			if r.debug {
				logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s:53 (START)", service, s)
			}
			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					d := net.Dialer{Timeout: 2 * time.Second}
					return d.DialContext(ctx, "udp", s+":53")
				},
			}
			cname, records, err := resolver.LookupSRV(ctx, "", "", service)
			duration := time.Since(queryStart)
			if err != nil {
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s:53 (ERROR in %v): %v", service, s, duration, err)
				}
			} else {
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s:53 (OK in %v): %d records", service, s, duration, len(records))
				}
			}
			resultCh <- srvResult{
				server:   s,
				cname:    cname,
				records:  records,
				err:      err,
				duration: duration,
			}
		}(server)
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	var receivedResults []srvResult
	for i := 0; i < len(servers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.records != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] SRV query %s: WINNER %s:53 (%v response, %v total)", service, result.server, result.duration, totalDuration)
				}
				return result.cname, result.records, nil
			}
		case <-timeout:
			if r.debug {
				var status []string
				for _, res := range receivedResults {
					if res.err != nil {
						status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
					} else {
						status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
					}
				}
				logging.Infof("[DNS-LOOKUP] SRV query %s timeout: received %d/%d responses: %v", service, len(receivedResults), len(servers), status)
			}
			return "", nil, fmt.Errorf("SRV lookup timeout")
		case <-ctx.Done():
			return "", nil, ctx.Err()
		}
	}

	if r.debug && len(receivedResults) > 0 {
		var status []string
		for _, res := range receivedResults {
			if res.err != nil {
				status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
			} else {
				status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
			}
		}
		logging.Infof("[DNS-LOOKUP] SRV query %s: all responses failed: %v", service, status)
	}
	return "", nil, fmt.Errorf("no servers responded")
}

// lookupHostWithServers queries A/AAAA records from explicit servers.
func (r *resolver) lookupHostWithServers(ctx context.Context, hostname string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers with timing and server tracking
	type hostResult struct {
		server    string
		addresses []string
		err       error
		duration  time.Duration
	}

	resultCh := make(chan hostResult, len(servers))
	if r.debug {
		logging.Infof("[DNS-LOOKUP] A/AAAA query %s: sending to %d servers: %v", hostname, len(servers), servers)
	}

	startTime := time.Now()
	for _, server := range servers {
		go func(s string) {
			queryStart := time.Now()
			if r.debug {
				logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s:53 (START)", hostname, s)
			}
			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					d := net.Dialer{Timeout: 2 * time.Second}
					return d.DialContext(ctx, "udp", s+":53")
				},
			}
			addresses, err := resolver.LookupHost(ctx, hostname)
			duration := time.Since(queryStart)
			if err != nil {
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s:53 (ERROR in %v): %v", hostname, s, duration, err)
				}
			} else {
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s:53 (OK in %v): %v", hostname, s, duration, addresses)
				}
			}
			resultCh <- hostResult{
				server:    s,
				addresses: addresses,
				err:       err,
				duration:  duration,
			}
		}(server)
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	var receivedResults []hostResult
	for i := 0; i < len(servers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.addresses != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] A/AAAA query %s: WINNER %s:53 (%v response, %v total)", hostname, result.server, result.duration, totalDuration)
				}
				return result.addresses, nil
			}
		case <-timeout:
			if r.debug {
				var status []string
				for _, res := range receivedResults {
					if res.err != nil {
						status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
					} else {
						status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
					}
				}
				logging.Infof("[DNS-LOOKUP] A/AAAA query %s timeout: received %d/%d responses: %v", hostname, len(receivedResults), len(servers), status)
			}
			return nil, fmt.Errorf("host lookup timeout")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	if r.debug && len(receivedResults) > 0 {
		var status []string
		for _, res := range receivedResults {
			if res.err != nil {
				status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
			} else {
				status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
			}
		}
		logging.Infof("[DNS-LOOKUP] A/AAAA query %s: all responses failed: %v", hostname, status)
	}
	return nil, fmt.Errorf("no servers responded")
}

// lookupAddrWithServers queries PTR records from explicit servers.
func (r *resolver) lookupAddrWithServers(ctx context.Context, ipAddr string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers with timing and server tracking
	type addrResult struct {
		server   string
		names    []string
		err      error
		duration time.Duration
	}

	resultCh := make(chan addrResult, len(servers))
	if r.debug {
		logging.Infof("[DNS-LOOKUP] PTR query %s: sending to %d servers: %v", ipAddr, len(servers), servers)
	}

	startTime := time.Now()
	for _, server := range servers {
		go func(s string) {
			queryStart := time.Now()
			if r.debug {
				logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s:53 (START)", ipAddr, s)
			}
			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					d := net.Dialer{Timeout: 2 * time.Second}
					return d.DialContext(ctx, "udp", s+":53")
				},
			}
			names, err := resolver.LookupAddr(ctx, ipAddr)
			duration := time.Since(queryStart)
			if err != nil {
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s:53 (ERROR in %v): %v", ipAddr, s, duration, err)
				}
			} else {
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s:53 (OK in %v): %v", ipAddr, s, duration, names)
				}
			}
			resultCh <- addrResult{
				server:   s,
				names:    names,
				err:      err,
				duration: duration,
			}
		}(server)
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	var receivedResults []addrResult
	for i := 0; i < len(servers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.names != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] PTR query %s: WINNER %s:53 (%v response, %v total)", ipAddr, result.server, result.duration, totalDuration)
				}
				return result.names, nil
			}
		case <-timeout:
			if r.debug {
				var status []string
				for _, res := range receivedResults {
					if res.err != nil {
						status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
					} else {
						status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
					}
				}
				logging.Infof("[DNS-LOOKUP] PTR query %s timeout: received %d/%d responses: %v", ipAddr, len(receivedResults), len(servers), status)
			}
			return nil, fmt.Errorf("PTR lookup timeout")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	if r.debug && len(receivedResults) > 0 {
		var status []string
		for _, res := range receivedResults {
			if res.err != nil {
				status = append(status, fmt.Sprintf("%s (err in %v)", res.server, res.duration))
			} else {
				status = append(status, fmt.Sprintf("%s (ok in %v)", res.server, res.duration))
			}
		}
		logging.Infof("[DNS-LOOKUP] PTR query %s: all responses failed: %v", ipAddr, status)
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

// ============================================================================
// Global resolver functions (backward compatibility with dnscache API)
// ============================================================================

var (
	LookupTimeout = 2 * time.Second
	FallbackWait  = 20 * time.Millisecond
)

// SetLookupTimeout sets the DNS lookup timeout for all queries.
func SetLookupTimeout(timeout time.Duration) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	LookupTimeout = timeout
}

// SetFallbackWait sets how long to wait before racing to fallback DNS servers.
func SetFallbackWait(wait time.Duration) {
	if wait <= 0 {
		wait = 20 * time.Millisecond
	}
	FallbackWait = wait
}

// resolverForServer creates a DNS resolver for a specific nameserver.
func resolverForServer(server string) *net.Resolver {
	addr := net.JoinHostPort(server, "53")
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: LookupTimeout}
			return dialer.DialContext(ctx, network, addr)
		},
	}
}

// LookupSRVWithServers performs SRV lookup against specific nameservers.
func LookupSRVWithServers(service string, servers []string) (string, []*net.SRV, error) {
	if len(servers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
		defer cancel()
		if debugLookup {
			logging.Infof("[DNS-LOOKUP] SRV query=%s using system resolver", service)
		}
		return net.DefaultResolver.LookupSRV(ctx, "", "", service)
	}
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	results := make(chan struct {
		cname    string
		addrs    []*net.SRV
		err      error
		server   string
		duration time.Duration
	}, len(servers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] SRV query=%s: sending to %d servers: %s", service, len(servers), strings.Join(servers, ", "))
	}
	queryStart := time.Now()
	for _, server := range servers {
		server := server
		go func() {
			serverQueryStart := time.Now()
			if debugLookup {
				logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s:53 (START)", service, server)
			}
			resolver := resolverForServer(server)
			cname, addrs, err := resolver.LookupSRV(ctx, "", "", service)
			duration := time.Since(serverQueryStart)
			if err != nil {
				if debugLookup {
					logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s:53 (ERROR in %v): %v", service, server, duration, err)
				}
			} else {
				if debugLookup {
					logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s:53 (OK in %v): %d records", service, server, duration, len(addrs))
				}
			}
			results <- struct {
				cname    string
				addrs    []*net.SRV
				err      error
				server   string
				duration time.Duration
			}{cname: cname, addrs: addrs, err: err, server: server, duration: duration}
		}()
	}
	var lastErr error
	var receivedResults int
	for i := 0; i < len(servers); i++ {
		select {
		case res := <-results:
			receivedResults++
			if res.err == nil && len(res.addrs) > 0 {
				totalDuration := time.Since(queryStart)
				if debugLookup {
					logging.Infof("[DNS-LOOKUP] SRV query %s: WINNER %s:53 (%v response, %v total)", service, res.server, res.duration, totalDuration)
				}
				return res.cname, res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] SRV query=%s timeout: received %d/%d responses", service, receivedResults, len(servers))
			}
			return "", nil, ctx.Err()
		}
	}
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] SRV query=%s: all %d responses failed or empty", service, len(servers))
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DNS SRV lookup failed for %s", service)
	}
	return "", nil, lastErr
}

// LookupHostWithServers performs host (A/AAAA) lookup against specific nameservers.
func LookupHostWithServers(hostname string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
		defer cancel()
		if debugLookup {
			logging.Infof("[DNS-LOOKUP] A/AAAA query=%s using system resolver", hostname)
		}
		return net.DefaultResolver.LookupHost(ctx, hostname)
	}
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	results := make(chan struct {
		addrs  []string
		err    error
		server string
	}, len(servers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] A/AAAA query=%s servers=%s", hostname, strings.Join(servers, ", "))
	}
	for _, server := range servers {
		server := server
		go func() {
			resolver := resolverForServer(server)
			addrs, err := resolver.LookupHost(ctx, hostname)
			results <- struct {
				addrs  []string
				err    error
				server string
			}{addrs: addrs, err: err, server: server}
		}()
	}
	var lastErr error
	for i := 0; i < len(servers); i++ {
		select {
		case res := <-results:
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] A/AAAA response server=%s error=%v", res.server, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] A/AAAA response server=%s addrs=%d", res.server, len(res.addrs))
				}
			}
			if res.err == nil && len(res.addrs) > 0 {
				return res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] A/AAAA query=%s timeout=%v", hostname, ctx.Err())
			}
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DNS A/AAAA lookup failed for %s", hostname)
	}
	return nil, lastErr
}

// LookupAddrWithServers performs reverse DNS (PTR) lookup against specific nameservers.
func LookupAddrWithServers(ipAddr string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
		defer cancel()
		if debugLookup {
			logging.Infof("[DNS-LOOKUP] PTR query=%s using system resolver", ipAddr)
		}
		return net.DefaultResolver.LookupAddr(ctx, ipAddr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	results := make(chan struct {
		names  []string
		err    error
		server string
	}, len(servers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] PTR query=%s servers=%s", ipAddr, strings.Join(servers, ", "))
	}
	for _, server := range servers {
		server := server
		go func() {
			resolver := resolverForServer(server)
			names, err := resolver.LookupAddr(ctx, ipAddr)
			results <- struct {
				names  []string
				err    error
				server string
			}{names: names, err: err, server: server}
		}()
	}
	var lastErr error
	for i := 0; i < len(servers); i++ {
		select {
		case res := <-results:
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] PTR response server=%s error=%v", res.server, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] PTR response server=%s names=%d", res.server, len(res.names))
				}
			}
			if res.err == nil && len(res.names) > 0 {
				return res.names, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] PTR query=%s timeout=%v", ipAddr, ctx.Err())
			}
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DNS PTR lookup failed for %s", ipAddr)
	}
	return nil, lastErr
}

// LookupSRVWithFallback performs SRV lookup with preferred and fallback nameservers.
func LookupSRVWithFallback(service string, preferred []string, fallback []string) (string, []*net.SRV, error) {
	if len(preferred) == 0 {
		return LookupSRVWithServers(service, fallback)
	}

	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	total := len(preferred)
	results := make(chan struct {
		cname  string
		addrs  []*net.SRV
		err    error
		server string
		tier   string
	}, len(preferred)+len(fallback))

	startLookups := func(servers []string, tier string) {
		for _, server := range servers {
			server := server
			go func() {
				resolver := resolverForServer(server)
				cname, addrs, err := resolver.LookupSRV(ctx, "", "", service)
				results <- struct {
					cname  string
					addrs  []*net.SRV
					err    error
					server string
					tier   string
				}{cname: cname, addrs: addrs, err: err, server: server, tier: tier}
			}()
		}
	}

	if debugLookup {
		logging.Infof("[DNS-LOOKUP] SRV query=%s preferred=%s fallback=%s wait=%s", service, strings.Join(preferred, ", "), strings.Join(fallback, ", "), FallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if FallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(FallbackWait)
		}
	}

	var lastErr error
	var timerC <-chan time.Time
	if timer != nil {
		timerC = timer.C
	}
	for total > 0 {
		select {
		case res := <-results:
			total--
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] SRV response server=%s tier=%s error=%v", res.server, res.tier, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] SRV response server=%s tier=%s records=%d", res.server, res.tier, len(res.addrs))
				}
			}
			if res.err == nil && len(res.addrs) > 0 {
				if timer != nil {
					timer.Stop()
				}
				return res.cname, res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] SRV query=%s timeout=%v", service, ctx.Err())
			}
			return "", nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugLookup {
					logging.Infof("[DNS-LOOKUP] SRV fallback triggered after %s", FallbackWait)
				}
				startLookups(fallback, "fallback")
				fallbackStarted = true
				total += len(fallback)
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("DNS SRV lookup failed for %s", service)
	}
	return "", nil, lastErr
}

// LookupHostWithFallback performs host (A/AAAA) lookup with preferred and fallback nameservers.
func LookupHostWithFallback(hostname string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		return LookupHostWithServers(hostname, fallback)
	}

	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	total := len(preferred)
	results := make(chan struct {
		addrs  []string
		err    error
		server string
		tier   string
	}, len(preferred)+len(fallback))

	startLookups := func(servers []string, tier string) {
		for _, server := range servers {
			server := server
			go func() {
				resolver := resolverForServer(server)
				addrs, err := resolver.LookupHost(ctx, hostname)
				results <- struct {
					addrs  []string
					err    error
					server string
					tier   string
				}{addrs: addrs, err: err, server: server, tier: tier}
			}()
		}
	}

	if debugLookup {
		logging.Infof("[DNS-LOOKUP] A/AAAA query=%s preferred=%s fallback=%s wait=%s", hostname, strings.Join(preferred, ", "), strings.Join(fallback, ", "), FallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if FallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(FallbackWait)
		}
	}

	var lastErr error
	var timerC <-chan time.Time
	if timer != nil {
		timerC = timer.C
	}
	for total > 0 {
		select {
		case res := <-results:
			total--
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] A/AAAA response server=%s tier=%s error=%v", res.server, res.tier, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] A/AAAA response server=%s tier=%s addrs=%d", res.server, res.tier, len(res.addrs))
				}
			}
			if res.err == nil && len(res.addrs) > 0 {
				if timer != nil {
					timer.Stop()
				}
				return res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] A/AAAA query=%s timeout=%v", hostname, ctx.Err())
			}
			return nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugLookup {
					logging.Infof("[DNS-LOOKUP] A/AAAA fallback triggered after %s", FallbackWait)
				}
				startLookups(fallback, "fallback")
				fallbackStarted = true
				total += len(fallback)
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("DNS A/AAAA lookup failed for %s", hostname)
	}
	return nil, lastErr
}

// LookupAddrWithFallback performs reverse DNS (PTR) lookup with preferred and fallback nameservers.
func LookupAddrWithFallback(ipAddr string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		return LookupAddrWithServers(ipAddr, fallback)
	}

	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	total := len(preferred)
	results := make(chan struct {
		names  []string
		err    error
		server string
		tier   string
	}, len(preferred)+len(fallback))

	startLookups := func(servers []string, tier string) {
		for _, server := range servers {
			server := server
			go func() {
				resolver := resolverForServer(server)
				names, err := resolver.LookupAddr(ctx, ipAddr)
				results <- struct {
					names  []string
					err    error
					server string
					tier   string
				}{names: names, err: err, server: server, tier: tier}
			}()
		}
	}

	if debugLookup {
		logging.Infof("[DNS-LOOKUP] PTR query=%s preferred=%s fallback=%s wait=%s", ipAddr, strings.Join(preferred, ", "), strings.Join(fallback, ", "), FallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if FallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(FallbackWait)
		}
	}

	var lastErr error
	var timerC <-chan time.Time
	if timer != nil {
		timerC = timer.C
	}
	for total > 0 {
		select {
		case res := <-results:
			total--
			if debugLookup {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] PTR response server=%s tier=%s error=%v", res.server, res.tier, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] PTR response server=%s tier=%s names=%d", res.server, res.tier, len(res.names))
				}
			}
			if res.err == nil && len(res.names) > 0 {
				if timer != nil {
					timer.Stop()
				}
				return res.names, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			if debugLookup {
				logging.Infof("[DNS-LOOKUP] PTR query=%s timeout=%v", ipAddr, ctx.Err())
			}
			return nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugLookup {
					logging.Infof("[DNS-LOOKUP] PTR fallback triggered after %s", FallbackWait)
				}
				startLookups(fallback, "fallback")
				fallbackStarted = true
				total += len(fallback)
			}
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("DNS PTR lookup failed for %s", ipAddr)
	}
	return nil, lastErr
}
