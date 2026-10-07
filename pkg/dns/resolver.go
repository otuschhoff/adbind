package dns

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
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

	// Seed domain DNS servers from persisted topology first.
	domainServerCount := seedTierManagerFromTopology(tierManager)

	// Load usable OS DNS servers.
	osServers := sanitizeBootstrapDNSServers(loadOSDNSServersFromResolvConf())
	if len(osServers) == 0 && domainServerCount == 0 {
		fallback := strings.TrimSpace(opts.BootstrapFallbackDNS)
		if fallback != "" {
			if !isUsableBootstrapDNSServer(fallback) {
				logging.Warnf("[DNS-SERVERS] Ignoring invalid --dns-fallback value %q", fallback)
			} else {
				osServers = []string{fallback}
				logging.Infof("[DNS-SERVERS] Using configured DNS bootstrap fallback server: %s", fallback)
			}
		}
	}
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

// RefreshGlobalResolverDomainServersFromTopology reloads resolver domain-server tiers
// from the current topology provider state. It is safe to call repeatedly.
func RefreshGlobalResolverDomainServersFromTopology() {
	if globalResolver == nil {
		return
	}
	seedTierManagerFromTopology(globalResolver.GetServerTierManager())
}

func InvalidateDiscoveryRecords(queries, hosts []string) {
	if current, ok := globalResolver.(*resolver); ok {
		current.invalidateDiscoveryRecords(queries, hosts)
	}
}

func (r *resolver) invalidateDiscoveryRecords(queries, hosts []string) {
	if r.wire != nil {
		for _, name := range append(append([]string(nil), queries...), hosts...) {
			r.wire.removeName(name)
		}
	}
	for _, query := range queries {
		r.cache.Remove(strings.TrimSuffix(query, "."))
		r.cache.Remove(strings.TrimSuffix(query, ".") + ".")
	}
	for _, host := range hosts {
		r.hostCache.Remove(strings.TrimSuffix(host, "."))
		r.hostCache.Remove(strings.TrimSuffix(host, ".") + ".")
	}
}

// ============================================================================
// Singleton DNS Resolver (thread-safe)
// ============================================================================

var (
	globalResolver Resolver
	initOnce       sync.Once
	ipv6DetectOnce sync.Once
	hasIPv6Cached  bool
)

// InitializeGlobalResolver sets up the singleton DNS resolver for the entire application.
// This should be called exactly once during application startup with configuration.
// Subsequent calls are safe (no-op) but only the first call's config is used.
func InitializeGlobalResolver(opts ResolverOptions) {
	initOnce.Do(func() {
		if opts.PrimaryDomain != "" {
			SetPrimaryDNSDomain(opts.PrimaryDomain)
			SetDefaultLookupDomain(opts.PrimaryDomain)
		}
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

func IsResolverInitialized() bool {
	return globalResolver != nil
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

func seedTierManagerFromTopology(tm ServerTierManager) int {
	if tm == nil {
		return 0
	}
	provider := getTopologyDNSProvider()
	if provider == nil {
		return 0
	}
	total := 0
	for _, domain := range provider.Domains() {
		servers := sanitizeBootstrapDNSServers(provider.DNSServers(domain))
		if len(servers) == 0 {
			continue
		}
		tm.SetDomainServers(domain, servers)
		total += len(servers)
	}
	return total
}

func sanitizeBootstrapDNSServers(servers []string) []string {
	if len(servers) == 0 {
		return nil
	}
	result := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, server := range servers {
		s := strings.TrimSpace(server)
		if !isUsableBootstrapDNSServer(s) {
			continue
		}
		k := strings.ToLower(s)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		result = append(result, s)
	}
	return result
}

func isUsableBootstrapDNSServer(server string) bool {
	server = strings.TrimSpace(server)
	if server == "" {
		return false
	}
	lower := strings.ToLower(server)
	if lower == "0" || lower == "localhost" {
		return false
	}
	ip := net.ParseIP(server)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	return true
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

// lookupSRVWithServers queries SRV records from explicit servers.
func (r *resolver) lookupSRVWithServers(ctx context.Context, service string, servers []string) (string, []*net.SRV, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
		return "", nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers with timing and server tracking
	type srvResult struct {
		server   string
		cname    string
		records  []*net.SRV
		err      error
		duration time.Duration
	}

	resultCh := make(chan srvResult)
	if r.debug {
		logging.Infof("[DNS-LOOKUP] SRV query %s: sending to %d servers: %v", service, len(dialServers), dialServers)
	}

	startTime := time.Now()
	jobs := make(chan string, len(dialServers))
	for _, server := range dialServers {
		jobs <- server
	}
	close(jobs)
	count := len(dialServers)
	if count > 4 {
		count = 4
	}
	for worker := 0; worker < count; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for server := range jobs {
				if ctx.Err() != nil {
					return
				}
				s := server
				queryStart := time.Now()
				endpoint := normalizeDNSServerEndpoint(s, "53")
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s (START)", service, endpoint)
				}
				resolver := &net.Resolver{
					PreferGo: true,
					Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
						d := net.Dialer{Timeout: 2 * time.Second, Control: netutil.GuardLocalProxyDial}
						return d.DialContext(ctx, network, endpoint)
					},
				}
				complete, admitted := beginDNSAttempt(service, s)
				attemptCtx, cancelAttempt := context.WithTimeout(ctx, 2*time.Second)
				var cname string
				var records []*net.SRV
				var err error
				if admitted {
					cname, records, err = resolver.LookupSRV(attemptCtx, "", "", service)
				} else {
					err = &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true, Name: service}
				}
				cancelAttempt()
				if admitted {
					if ctx.Err() != nil {
						complete(context.Canceled)
					} else {
						complete(err)
					}
				}
				duration := time.Since(queryStart)
				if err != nil {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s (ERROR in %v): %v", service, endpoint, duration, err)
					}
				} else {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] SRV query %s -> %s (OK in %v): %d records", service, endpoint, duration, len(records))
					}
				}
				result := srvResult{
					server:   s,
					cname:    cname,
					records:  records,
					err:      err,
					duration: duration,
				}
				select {
				case resultCh <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	var receivedResults []srvResult
	for i := 0; i < len(dialServers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.records != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] SRV query %s: WINNER %s (%v response, %v total)", service, normalizeDNSServerEndpoint(result.server, "53"), result.duration, totalDuration)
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
				logging.Infof("[DNS-LOOKUP] SRV query %s timeout: received %d/%d responses: %v", service, len(receivedResults), len(dialServers), status)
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
	failures := make([]error, 0, len(receivedResults))
	for _, result := range receivedResults {
		if result.err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", result.server, result.err))
		}
	}
	return "", nil, errors.Join(failures...)
}

// lookupHostWithServers queries A/AAAA records from explicit servers.
func (r *resolver) lookupHostWithServers(ctx context.Context, hostname string, servers []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers with timing and server tracking
	type hostResult struct {
		server    string
		addresses []string
		err       error
		duration  time.Duration
	}

	resultCh := make(chan hostResult)
	if r.debug {
		logging.Infof("[DNS-LOOKUP] A/AAAA query %s: sending to %d servers: %v", hostname, len(dialServers), dialServers)
	}

	startTime := time.Now()
	jobs := make(chan string, len(dialServers))
	for _, server := range dialServers {
		jobs <- server
	}
	close(jobs)
	count := len(dialServers)
	if count > 4 {
		count = 4
	}
	for worker := 0; worker < count; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for server := range jobs {
				if ctx.Err() != nil {
					return
				}
				s := server
				queryStart := time.Now()
				endpoint := normalizeDNSServerEndpoint(s, "53")
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s (START)", hostname, endpoint)
				}
				resolver := &net.Resolver{
					PreferGo: true,
					Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
						d := net.Dialer{Timeout: 2 * time.Second, Control: netutil.GuardLocalProxyDial}
						return d.DialContext(ctx, network, endpoint)
					},
				}
				complete, admitted := beginDNSAttempt(hostname, s)
				attemptCtx, cancelAttempt := context.WithTimeout(ctx, 2*time.Second)
				var addresses []string
				var err error
				if admitted {
					addresses, err = resolver.LookupHost(attemptCtx, hostname)
				} else {
					err = &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true, Name: hostname}
				}
				cancelAttempt()
				if admitted {
					if ctx.Err() != nil {
						complete(context.Canceled)
					} else {
						complete(err)
					}
				}
				duration := time.Since(queryStart)
				if err != nil {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s (ERROR in %v): %v", hostname, endpoint, duration, err)
					}
				} else {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] A/AAAA query %s -> %s (OK in %v): %v", hostname, endpoint, duration, addresses)
					}
				}
				result := hostResult{
					server:    s,
					addresses: addresses,
					err:       err,
					duration:  duration,
				}
				select {
				case resultCh <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	var receivedResults []hostResult
	for i := 0; i < len(dialServers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.addresses != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] A/AAAA query %s: WINNER %s (%v response, %v total)", hostname, normalizeDNSServerEndpoint(result.server, "53"), result.duration, totalDuration)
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
				logging.Infof("[DNS-LOOKUP] A/AAAA query %s timeout: received %d/%d responses: %v", hostname, len(receivedResults), len(dialServers), status)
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
	failures := make([]error, 0, len(receivedResults))
	for _, result := range receivedResults {
		if result.err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", result.server, result.err))
		}
	}
	return nil, errors.Join(failures...)
}

// lookupAddrWithServers queries PTR records from explicit servers.
func (r *resolver) lookupAddrWithServers(ctx context.Context, ipAddr string, servers []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}

	// Race queries to all servers with timing and server tracking
	type addrResult struct {
		server   string
		names    []string
		err      error
		duration time.Duration
	}

	resultCh := make(chan addrResult)
	if r.debug {
		logging.Infof("[DNS-LOOKUP] PTR query %s: sending to %d servers: %v", ipAddr, len(dialServers), dialServers)
	}

	startTime := time.Now()
	jobs := make(chan string, len(dialServers))
	for _, server := range dialServers {
		jobs <- server
	}
	close(jobs)
	count := len(dialServers)
	if count > 4 {
		count = 4
	}
	for worker := 0; worker < count; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for server := range jobs {
				if ctx.Err() != nil {
					return
				}
				s := server
				queryStart := time.Now()
				endpoint := normalizeDNSServerEndpoint(s, "53")
				if r.debug {
					logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s (START)", ipAddr, endpoint)
				}
				resolver := &net.Resolver{
					PreferGo: true,
					Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
						d := net.Dialer{Timeout: 2 * time.Second, Control: netutil.GuardLocalProxyDial}
						return d.DialContext(ctx, network, endpoint)
					},
				}
				complete, admitted := beginDNSAttempt(ipAddr, s)
				attemptCtx, cancelAttempt := context.WithTimeout(ctx, 2*time.Second)
				var names []string
				var err error
				if admitted {
					names, err = resolver.LookupAddr(attemptCtx, ipAddr)
				} else {
					err = &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true, Name: ipAddr}
				}
				cancelAttempt()
				if admitted {
					if ctx.Err() != nil {
						complete(context.Canceled)
					} else {
						complete(err)
					}
				}
				duration := time.Since(queryStart)
				if err != nil {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s (ERROR in %v): %v", ipAddr, endpoint, duration, err)
					}
				} else {
					if r.debug {
						logging.Debugf("[DNS-LOOKUP] PTR query %s -> %s (OK in %v): %v", ipAddr, endpoint, duration, names)
					}
				}
				result := addrResult{
					server:   s,
					names:    names,
					err:      err,
					duration: duration,
				}
				select {
				case resultCh <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Wait for first successful result or timeout
	timeout := time.After(5 * time.Second)
	var receivedResults []addrResult
	for i := 0; i < len(dialServers); i++ {
		select {
		case result := <-resultCh:
			receivedResults = append(receivedResults, result)
			if result.err == nil && result.names != nil {
				totalDuration := time.Since(startTime)
				if r.debug {
					logging.Infof("[DNS-LOOKUP] PTR query %s: WINNER %s (%v response, %v total)", ipAddr, normalizeDNSServerEndpoint(result.server, "53"), result.duration, totalDuration)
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
				logging.Infof("[DNS-LOOKUP] PTR query %s timeout: received %d/%d responses: %v", ipAddr, len(receivedResults), len(dialServers), status)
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
	failures := make([]error, 0, len(receivedResults))
	for _, result := range receivedResults {
		if result.err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", result.server, result.err))
		}
	}
	return nil, errors.Join(failures...)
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
	addr := normalizeDNSServerEndpoint(server, "53")
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: LookupTimeout, Control: netutil.GuardLocalProxyDial}
			return dialer.DialContext(ctx, network, addr)
		},
	}
}

func filterDialableDNSServers(servers []string) []string {
	return filterDialableDNSServersWithProbe(servers, hasIPv6Interfaces)
}

func filterDialableDNSServersWithProbe(servers []string, probe func() bool) []string {
	if len(servers) == 0 {
		return nil
	}

	allowIPv6 := probe()
	filtered := make([]string, 0, len(servers))
	for _, server := range servers {
		host := extractDNSHost(server)
		if host == "" {
			continue
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil && !allowIPv6 {
			continue
		}
		filtered = append(filtered, server)
	}
	return filtered
}

func extractDNSHost(server string) string {
	trimmed := strings.TrimSpace(server)
	if trimmed == "" {
		return ""
	}

	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(host, "[]")
	}

	return strings.Trim(trimmed, "[]")
}

func hasIPv6Interfaces() bool {
	ipv6DetectOnce.Do(func() {
		hasIPv6Cached = detectHasIPv6Interfaces()
	})
	return hasIPv6Cached
}

func detectHasIPv6Interfaces() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true
	}

	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip == nil || ip.To4() != nil || ip.IsLoopback() {
				continue
			}
			return true
		}
	}

	return false
}

func normalizeDNSServerEndpoint(server, defaultPort string) string {
	trimmed := strings.TrimSpace(server)
	if trimmed == "" {
		return net.JoinHostPort("", defaultPort)
	}

	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if port == "" {
			port = defaultPort
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), port)
	}

	bare := strings.Trim(trimmed, "[]")
	if ip := net.ParseIP(bare); ip != nil {
		return net.JoinHostPort(bare, defaultPort)
	}

	return net.JoinHostPort(trimmed, defaultPort)
}

// lookupSRVWithServers performs SRV lookup using the registered DNS lookup plan.
// The servers parameter is ignored to enforce server-tier routing.
func lookupSRVWithServers(service string, servers []string) (string, []*net.SRV, error) {
	_ = servers
	domain := extractDomainFromService(service)
	resolver := GetResolver()
	preferred, fallback := resolver.GetServerTierManager().LookupPlan(domain)
	if len(preferred) == 0 && len(fallback) == 0 {
		return "", nil, fmt.Errorf("no DNS servers configured for %s", service)
	}
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] SRV query=%s using tiered DNS servers (preferred=%v fallback=%v)", service, preferred, fallback)
	}
	return lookupSRVWithFallback(service, preferred, fallback)
}

// lookupHostWithServers performs host (A/AAAA) lookup against specific nameservers.
func lookupHostWithServers(hostname string, servers []string) ([]string, error) {
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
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
	}, len(dialServers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] A/AAAA query=%s servers=%s", hostname, strings.Join(dialServers, ", "))
	}
	for _, server := range dialServers {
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
	for i := 0; i < len(dialServers); i++ {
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

// lookupAddrWithServers performs reverse DNS (PTR) lookup against specific nameservers.
func lookupAddrWithServers(ipAddr string, servers []string) ([]string, error) {
	dialServers := filterDialableDNSServers(servers)
	if len(dialServers) == 0 {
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
	}, len(dialServers))
	if debugLookup {
		logging.Infof("[DNS-LOOKUP] PTR query=%s servers=%s", ipAddr, strings.Join(dialServers, ", "))
	}
	for _, server := range dialServers {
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
	for i := 0; i < len(dialServers); i++ {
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

// lookupSRVWithFallback performs SRV lookup with preferred and fallback nameservers.
func lookupSRVWithFallback(service string, preferred []string, fallback []string) (string, []*net.SRV, error) {
	preferred = filterDialableDNSServers(preferred)
	fallback = filterDialableDNSServers(fallback)

	if len(preferred) == 0 {
		preferred = fallback
		fallback = nil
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

// lookupHostWithFallback performs host (A/AAAA) lookup with preferred and fallback nameservers.
func lookupHostWithFallback(hostname string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		preferred = fallback
		fallback = nil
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

// lookupAddrWithFallback performs reverse DNS (PTR) lookup with preferred and fallback nameservers.
func lookupAddrWithFallback(ipAddr string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		preferred = fallback
		fallback = nil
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
