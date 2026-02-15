// Package ldapclient provides LDAP client functionality for Active Directory queries.
// It handles user/group lookups, authentication, and POSIX attribute mapping.
package ldapclient

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/otuschhoff/adbind/pkg/logging"

	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/flags"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/krb5"
)



// DNS cache for SRV and A record lookups with TTL support
type dnsCacheEntry struct {
	records       []*net.SRV // For SRV queries
	addresses     []string   // For A/AAAA queries
	ptrRecords    []string   // For PTR queries
	ttl           time.Duration
	lastRefreshed time.Time
	negative      bool
}

var (
	dnsCacheMu       sync.Mutex
	dnsCache         = make(map[string]*dnsCacheEntry)
	debugDNSCache    bool // Global flag for DNS cache debugging
	debugDNSLookups  bool // Global flag for DNS lookup debugging
	negativeCacheTTL = time.Hour

	dcRouterMu sync.Mutex
	dcRouters  = make(map[string]*dcrouter.Router)

	dnsServerMu       sync.RWMutex
	defaultDNSServers []string
	domainDNSServers  = make(map[string][]string)
	siteDNSServers    = make(map[string][]string)
	domainSiteName    = make(map[string]string)
	primaryDNSDomain  string
	dnsLookupTimeout  = 2 * time.Second
	dnsFallbackWait   = 20 * time.Millisecond
)

func init() {
	defaultDNSServers = loadOSDNSServers()
}

func getDomainRouter(dnsDomain string) *dcrouter.Router {
	if dnsDomain == "" {
		return dcrouter.NewRouter()
	}
	key := strings.ToLower(dnsDomain)
	dcRouterMu.Lock()
	defer dcRouterMu.Unlock()
	if router, ok := dcRouters[key]; ok {
		return router
	}
	router := dcrouter.NewRouter()
	dcRouters[key] = router
	return router
}

func getDomainSite(dnsDomain string) string {
	if dnsDomain == "" {
		return ""
	}
	key := strings.ToLower(dnsDomain)
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	return domainSiteName[key]
}

func resolveDCIPs(host string) ([]string, error) {
	if host == "" {
		return nil, nil
	}
	ips, err := lookupHostWithServers(host, defaultDNSServers)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

func updateRouterSite(dnsDomain string, router *dcrouter.Router) {
	if router == nil || dnsDomain == "" {
		return
	}
	site := getDomainSite(dnsDomain)
	if site == "" {
		return
	}
	service := fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, dnsDomain)
	servers := getDNSServersForName(service)
	_, addrs, err := lookupSRVWithServers(service, servers)
	if err != nil || len(addrs) == 0 {
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] Site SRV lookup failed for %s: %v", service, err)
		}
		return
	}
	router.UpdateSiteSRV(site, addrs, resolveDCIPs)
}

// SetDNSCacheDebug enables or disables DNS cache debug logging
func SetDNSCacheDebug(enabled bool) {
	debugDNSCache = enabled
	if enabled {
		if len(defaultDNSServers) == 0 {
			logging.Infof("[DNS-CACHE] No OS DNS servers discovered; using system resolver")
		} else {
			logging.Infof("[DNS-CACHE] OS DNS servers: %s", strings.Join(defaultDNSServers, ", "))
		}
	}
}

// SetDNSLookupsDebug enables or disables DNS lookup debug logging.
func SetDNSLookupsDebug(enabled bool) {
	debugDNSLookups = enabled
	if enabled {
		if len(defaultDNSServers) == 0 {
			logging.Infof("[DNS-LOOKUP] No OS DNS servers discovered; using system resolver")
		} else {
			logging.Infof("[DNS-LOOKUP] OS DNS servers: %s", strings.Join(defaultDNSServers, ", "))
		}
	}
}

// SetPrimaryDNSDomain sets the primary DNS domain used for PTR lookups.
func SetPrimaryDNSDomain(domain string) {
	dnsServerMu.Lock()
	primaryDNSDomain = strings.ToLower(domain)
	dnsServerMu.Unlock()
}

// SetDNSCacheNegativeTTL sets the TTL for negative DNS cache entries.
// If ttl is <= 0, it defaults to 1 hour.
func SetDNSCacheNegativeTTL(ttl time.Duration) {
	if ttl <= 0 {
		negativeCacheTTL = time.Hour
		return
	}
	negativeCacheTTL = ttl
}

// SetDNSFallbackWait sets how long to wait before racing to all DC DNS servers.
// If wait is <= 0, it defaults to 20ms.
func SetDNSFallbackWait(wait time.Duration) {
	if wait <= 0 {
		dnsFallbackWait = 20 * time.Millisecond
		return
	}
	dnsFallbackWait = wait
}

func loadOSDNSServers() []string {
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

func setDomainDNSServers(domain string, servers []string) {
	if domain == "" || len(servers) == 0 {
		return
	}
	unique := []string{}
	seen := make(map[string]struct{})
	for _, server := range servers {
		if server == "" {
			continue
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		unique = append(unique, server)
	}
	if len(unique) == 0 {
		return
	}
	dnsServerMu.Lock()
	domainDNSServers[strings.ToLower(domain)] = unique
	dnsServerMu.Unlock()
	if debugDNSCache {
		logging.Infof("[DNS-CACHE] Domain DNS servers set for %s: %s", strings.ToLower(domain), strings.Join(unique, ", "))
	}
}

// SetDomainSitePreference records the client site name and primes site-scoped DNS servers.
func SetDomainSitePreference(domain string, site string) {
	if domain == "" || site == "" {
		return
	}
	lowerDomain := strings.ToLower(domain)
	dnsServerMu.Lock()
	domainSiteName[lowerDomain] = site
	dnsServerMu.Unlock()
	if debugDNSLookups {
		logging.Infof("[DNS-LOOKUP] Site preference set for %s: %s", lowerDomain, site)
	}
	updateSiteDNSServersFromSRV(lowerDomain, site)
}

func removeServers(source []string, remove []string) []string {
	if len(source) == 0 {
		return nil
	}
	if len(remove) == 0 {
		return source
	}
	removeSet := make(map[string]struct{}, len(remove))
	for _, server := range remove {
		removeSet[server] = struct{}{}
	}
	result := make([]string, 0, len(source))
	for _, server := range source {
		if _, ok := removeSet[server]; ok {
			continue
		}
		result = append(result, server)
	}
	return result
}

func getDNSLookupPlanForName(name string) (preferred []string, fallback []string) {
	lower := strings.ToLower(name)
	dnsServerMu.RLock()
	bestMatch := ""
	for domain := range domainDNSServers {
		if strings.HasSuffix(lower, domain) {
			if len(domain) > len(bestMatch) {
				bestMatch = domain
			}
		}
	}
	var domainServers []string
	var siteServers []string
	if bestMatch != "" {
		domainServers = domainDNSServers[bestMatch]
		siteServers = siteDNSServers[bestMatch]
	}
	dnsServerMu.RUnlock()

	if len(siteServers) > 0 {
		preferred = siteServers
		fallback = removeServers(domainServers, siteServers)
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] Site-first DNS plan for %s (domain=%s) fallback_wait=%s", name, bestMatch, dnsFallbackWait)
		}
		return preferred, fallback
	}
	if len(domainServers) > 0 {
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] Domain DNS plan for %s (domain=%s)", name, bestMatch)
		}
		return domainServers, nil
	}
	if debugDNSLookups {
		if len(defaultDNSServers) == 0 {
			logging.Infof("[DNS-LOOKUP] System resolver plan for %s", name)
		} else {
			logging.Infof("[DNS-LOOKUP] OS DNS plan for %s: %s", name, strings.Join(defaultDNSServers, ", "))
		}
	}
	return defaultDNSServers, nil
}

func getDNSLookupPlanForAddr() (preferred []string, fallback []string) {
	dnsServerMu.RLock()
	domain := primaryDNSDomain
	var domainServers []string
	var siteServers []string
	if domain != "" {
		domainServers = domainDNSServers[domain]
		siteServers = siteDNSServers[domain]
	}
	dnsServerMu.RUnlock()

	if len(siteServers) > 0 {
		preferred = siteServers
		fallback = removeServers(domainServers, siteServers)
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] Site-first PTR plan (domain=%s) fallback_wait=%s", domain, dnsFallbackWait)
		}
		return preferred, fallback
	}
	if len(domainServers) > 0 {
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] Domain PTR plan (domain=%s)", domain)
		}
		return domainServers, nil
	}
	if debugDNSLookups {
		if len(defaultDNSServers) == 0 {
			logging.Infof("[DNS-LOOKUP] System resolver plan for PTR")
		} else {
			logging.Infof("[DNS-LOOKUP] OS DNS plan for PTR: %s", strings.Join(defaultDNSServers, ", "))
		}
	}
	return defaultDNSServers, nil
}

func getDNSServersForName(name string) []string {
	lower := strings.ToLower(name)
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()

	bestMatch := ""
	for domain := range domainDNSServers {
		if strings.HasSuffix(lower, domain) {
			if len(domain) > len(bestMatch) {
				bestMatch = domain
			}
		}
	}
	if bestMatch != "" {
		servers := domainDNSServers[bestMatch]
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] Using domain DNS servers for %s (match: %s): %s", name, bestMatch, strings.Join(servers, ", "))
		}
		return servers
	}
	if debugDNSLookups {
		if len(defaultDNSServers) == 0 {
			logging.Infof("[DNS-LOOKUP] Using system resolver for %s", name)
		} else {
			logging.Infof("[DNS-LOOKUP] Using OS DNS servers for %s: %s", name, strings.Join(defaultDNSServers, ", "))
		}
	}
	return defaultDNSServers
}

func getDNSServersForAddr() []string {
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	if primaryDNSDomain != "" {
		if servers, ok := domainDNSServers[primaryDNSDomain]; ok {
			if debugDNSLookups {
				logging.Infof("[DNS-LOOKUP] Using domain DNS servers for PTR (%s): %s", primaryDNSDomain, strings.Join(servers, ", "))
			}
			return servers
		}
	}
	if debugDNSLookups {
		if len(defaultDNSServers) == 0 {
			logging.Infof("[DNS-LOOKUP] Using system resolver for PTR lookup")
		} else {
			logging.Infof("[DNS-LOOKUP] Using OS DNS servers for PTR lookup: %s", strings.Join(defaultDNSServers, ", "))
		}
	}
	return defaultDNSServers
}

func resolverForServer(server string) *net.Resolver {
	addr := net.JoinHostPort(server, "53")
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: dnsLookupTimeout}
			return dialer.DialContext(ctx, network, addr)
		},
	}
}

func lookupSRVWithServers(service string, servers []string) (string, []*net.SRV, error) {
	if len(servers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
		defer cancel()
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] SRV query=%s using system resolver", service)
		}
		return net.DefaultResolver.LookupSRV(ctx, "", "", service)
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	results := make(chan struct {
		cname  string
		addrs  []*net.SRV
		err    error
		server string
	}, len(servers))
	if debugDNSLookups {
		logging.Infof("[DNS-LOOKUP] SRV query=%s servers=%s", service, strings.Join(servers, ", "))
	}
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
			}{cname: cname, addrs: addrs, err: err, server: server}
		}()
	}
	var lastErr error
	for i := 0; i < len(servers); i++ {
		select {
		case res := <-results:
			if debugDNSLookups {
				if res.err != nil {
					logging.Infof("[DNS-LOOKUP] SRV response server=%s error=%v", res.server, res.err)
				} else {
					logging.Infof("[DNS-LOOKUP] SRV response server=%s records=%d", res.server, len(res.addrs))
				}
			}
			if res.err == nil && len(res.addrs) > 0 {
				return res.cname, res.addrs, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if debugDNSLookups {
				logging.Infof("[DNS-LOOKUP] SRV query=%s timeout=%v", service, ctx.Err())
			}
			return "", nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DNS SRV lookup failed for %s", service)
	}
	return "", nil, lastErr
}

func lookupHostWithServers(hostname string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
		defer cancel()
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] A/AAAA query=%s using system resolver", hostname)
		}
		return net.DefaultResolver.LookupHost(ctx, hostname)
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	results := make(chan struct {
		addrs  []string
		err    error
		server string
	}, len(servers))
	if debugDNSLookups {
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
			if debugDNSLookups {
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
			if debugDNSLookups {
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

func lookupAddrWithServers(ipAddr string, servers []string) ([]string, error) {
	if len(servers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
		defer cancel()
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] PTR query=%s using system resolver", ipAddr)
		}
		return net.DefaultResolver.LookupAddr(ctx, ipAddr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	results := make(chan struct {
		names  []string
		err    error
		server string
	}, len(servers))
	if debugDNSLookups {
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
			if debugDNSLookups {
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
			if debugDNSLookups {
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

func lookupSRVWithFallback(service string, preferred []string, fallback []string) (string, []*net.SRV, error) {
	if len(preferred) == 0 {
		return lookupSRVWithServers(service, fallback)
	}

	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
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

	if debugDNSLookups {
		logging.Infof("[DNS-LOOKUP] SRV query=%s preferred=%s fallback=%s wait=%s", service, strings.Join(preferred, ", "), strings.Join(fallback, ", "), dnsFallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if dnsFallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(dnsFallbackWait)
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
			if debugDNSLookups {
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
			if debugDNSLookups {
				logging.Infof("[DNS-LOOKUP] SRV query=%s timeout=%v", service, ctx.Err())
			}
			return "", nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugDNSLookups {
					logging.Infof("[DNS-LOOKUP] SRV fallback triggered after %s", dnsFallbackWait)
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

func lookupHostWithFallback(hostname string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		return lookupHostWithServers(hostname, fallback)
	}

	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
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

	if debugDNSLookups {
		logging.Infof("[DNS-LOOKUP] A/AAAA query=%s preferred=%s fallback=%s wait=%s", hostname, strings.Join(preferred, ", "), strings.Join(fallback, ", "), dnsFallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if dnsFallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(dnsFallbackWait)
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
			if debugDNSLookups {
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
			if debugDNSLookups {
				logging.Infof("[DNS-LOOKUP] A/AAAA query=%s timeout=%v", hostname, ctx.Err())
			}
			return nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugDNSLookups {
					logging.Infof("[DNS-LOOKUP] A/AAAA fallback triggered after %s", dnsFallbackWait)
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

func lookupAddrWithFallback(ipAddr string, preferred []string, fallback []string) ([]string, error) {
	if len(preferred) == 0 {
		return lookupAddrWithServers(ipAddr, fallback)
	}

	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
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

	if debugDNSLookups {
		logging.Infof("[DNS-LOOKUP] PTR query=%s preferred=%s fallback=%s wait=%s", ipAddr, strings.Join(preferred, ", "), strings.Join(fallback, ", "), dnsFallbackWait)
	}
	startLookups(preferred, "preferred")

	fallbackStarted := false
	var timer *time.Timer
	if len(fallback) > 0 {
		if dnsFallbackWait <= 0 {
			startLookups(fallback, "fallback")
			fallbackStarted = true
			total += len(fallback)
		} else {
			timer = time.NewTimer(dnsFallbackWait)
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
			if debugDNSLookups {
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
			if debugDNSLookups {
				logging.Infof("[DNS-LOOKUP] PTR query=%s timeout=%v", ipAddr, ctx.Err())
			}
			return nil, ctx.Err()
		case <-timerC:
			if !fallbackStarted && len(fallback) > 0 {
				if debugDNSLookups {
					logging.Infof("[DNS-LOOKUP] PTR fallback triggered after %s", dnsFallbackWait)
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

func updateDomainDNSServersFromSRV(dnsDomain string, addrs []*net.SRV) {
	if dnsDomain == "" || len(addrs) == 0 {
		return
	}
	defaultServers := defaultDNSServers
	seenHost := make(map[string]struct{})
	servers := []string{}
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		if _, ok := seenHost[host]; ok {
			continue
		}
		seenHost[host] = struct{}{}
		ips, err := lookupHostWithServers(host, defaultServers)
		if err != nil {
			if debugDNSCache {
				logging.Infof("[DNS-CACHE] Failed to resolve DC hostname for DNS server list: %s (%v)", host, err)
			}
			continue
		}
		servers = append(servers, ips...)
	}
	setDomainDNSServers(dnsDomain, servers)
}

func updateSiteDNSServersFromSRV(dnsDomain string, site string) {
	if dnsDomain == "" || site == "" {
		return
	}
	service := fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, dnsDomain)
	servers := getDNSServersForName(service)
	_, addrs, err := lookupSRVWithServers(service, servers)
	if err != nil || len(addrs) == 0 {
		if debugDNSLookups {
			logging.Infof("[DNS-LOOKUP] Site SRV lookup failed for %s: %v", service, err)
		}
		return
	}

	defaultServers := defaultDNSServers
	seenHost := make(map[string]struct{})
	resolved := []string{}
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		if _, ok := seenHost[host]; ok {
			continue
		}
		seenHost[host] = struct{}{}
		ips, err := lookupHostWithServers(host, defaultServers)
		if err != nil {
			if debugDNSLookups {
				logging.Infof("[DNS-LOOKUP] Failed to resolve site DC hostname: %s (%v)", host, err)
			}
			continue
		}
		resolved = append(resolved, ips...)
	}
	if len(resolved) == 0 {
		return
	}
	dnsServerMu.Lock()
	siteDNSServers[strings.ToLower(dnsDomain)] = resolved
	dnsServerMu.Unlock()
	if debugDNSLookups {
		logging.Infof("[DNS-LOOKUP] Site DNS servers set for %s (site=%s): %s", strings.ToLower(dnsDomain), site, strings.Join(resolved, ", "))
	}
}

// getDNSCacheKey creates a cache key from query type and domain
func getDNSCacheKey(queryType string, domain string) string {
	return queryType + ":" + domain
}

// formatExpiryDuration formats a duration as "(expiry in hh:mm:ss)" or "(expiry in mm:ss)"
// For durations < 1 hour, omits the hour component
func formatExpiryDuration(d time.Duration) string {
	totalSeconds := int(d.Seconds())
	hours := totalSeconds / 3600
	minutes := (totalSeconds % 3600) / 60
	seconds := totalSeconds % 60

	if hours > 0 {
		return fmt.Sprintf("(expiry in %d:%02d:%02d)", hours, minutes, seconds)
	}
	return fmt.Sprintf("(expiry in %d:%02d)", minutes, seconds)
}

// isCacheValid checks if a DNS cache entry should be refreshed
func (e *dnsCacheEntry) isValid() bool {
	if e == nil || e.ttl == 0 {
		return false
	}
	// Re-lookup if half the TTL has passed
	refreshTime := e.lastRefreshed.Add(e.ttl / 2)
	return time.Now().Before(refreshTime)
}

// getCachedDNSEntry returns a cached DNS entry if it's still valid
func getCachedDNSEntry(queryType string, domain string) ([]*net.SRV, bool) {
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()

	key := getDNSCacheKey(queryType, domain)
	entry, exists := dnsCache[key]
	if exists && entry.isValid() {
		if debugDNSCache {
			expiryIn := entry.lastRefreshed.Add(entry.ttl).Sub(time.Now())
			if entry.negative {
				logging.Infof("[DNS-CACHE] Negative cache hit (SRV): %s (TTL: %v) %s", domain, entry.ttl, formatExpiryDuration(expiryIn))
			} else {
				logging.Infof("[DNS-CACHE] Cache hit (SRV): %s (TTL: %v) %s", domain, entry.ttl, formatExpiryDuration(expiryIn))
			}
		}
		if entry.negative {
			return nil, true
		}
		return entry.records, false
	}
	if debugDNSCache && exists {
		if entry.negative {
			logging.Infof("[DNS-CACHE] Negative cache expired (SRV): %s (was TTL: %v)", domain, entry.ttl)
		} else {
			logging.Infof("[DNS-CACHE] Cache expired (SRV): %s (was TTL: %v)", domain, entry.ttl)
		}
	}
	return nil, false
}

// getCachedDNSAddresses returns cached A/AAAA records if still valid
func getCachedDNSAddresses(domain string) ([]string, bool) {
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()

	key := getDNSCacheKey("A", domain)
	entry, exists := dnsCache[key]
	if exists && entry.isValid() {
		if debugDNSCache {
			expiryIn := entry.lastRefreshed.Add(entry.ttl).Sub(time.Now())
			if entry.negative {
				logging.Infof("[DNS-CACHE] Negative cache hit (A): %s (TTL: %v) %s", domain, entry.ttl, formatExpiryDuration(expiryIn))
			} else {
				logging.Infof("[DNS-CACHE] Cache hit (A): %s (TTL: %v) %s", domain, entry.ttl, formatExpiryDuration(expiryIn))
			}
		}
		if entry.negative {
			return nil, true
		}
		return entry.addresses, false
	}
	if debugDNSCache && exists {
		if entry.negative {
			logging.Infof("[DNS-CACHE] Negative cache expired (A): %s (was TTL: %v)", domain, entry.ttl)
		} else {
			logging.Infof("[DNS-CACHE] Cache expired (A): %s (was TTL: %v)", domain, entry.ttl)
		}
	}
	return nil, false
}

// getCachedPTRRecords returns cached PTR records if still valid
func getCachedPTRRecords(ipAddr string) ([]string, bool) {
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()

	key := getDNSCacheKey("PTR", ipAddr)
	entry, exists := dnsCache[key]
	if exists && entry.isValid() {
		if debugDNSCache {
			expiryIn := entry.lastRefreshed.Add(entry.ttl).Sub(time.Now())
			if entry.negative {
				logging.Infof("[DNS-CACHE] Negative cache hit (PTR): %s (TTL: %v) %s", ipAddr, entry.ttl, formatExpiryDuration(expiryIn))
			} else {
				logging.Infof("[DNS-CACHE] Cache hit (PTR): %s (TTL: %v) %s", ipAddr, entry.ttl, formatExpiryDuration(expiryIn))
			}
		}
		if entry.negative {
			return nil, true
		}
		return entry.ptrRecords, false
	}
	if debugDNSCache && exists {
		if entry.negative {
			logging.Infof("[DNS-CACHE] Negative cache expired (PTR): %s (was TTL: %v)", ipAddr, entry.ttl)
		} else {
			logging.Infof("[DNS-CACHE] Cache expired (PTR): %s (was TTL: %v)", ipAddr, entry.ttl)
		}
	}
	return nil, false
}

// updateDNSCache stores a DNS query result in the cache with TTL
func updateDNSCache(queryType string, domain string, records []*net.SRV, addresses []string, ptrRecords []string, ttl time.Duration, negative bool) {
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()

	key := getDNSCacheKey(queryType, domain)
	dnsCache[key] = &dnsCacheEntry{
		records:       records,
		addresses:     addresses,
		ptrRecords:    ptrRecords,
		ttl:           ttl,
		lastRefreshed: time.Now(),
		negative:      negative,
	}
	if debugDNSCache {
		expiresAt := time.Now().Add(ttl)
		if negative {
			logging.Infof("[DNS-CACHE] Negative cache updated (%s): %s (TTL: %v) expires at %s", queryType, domain, ttl, expiresAt.Format("2006-01-02 15:04:05"))
		} else {
			logging.Infof("[DNS-CACHE] Cache updated (%s): %s (TTL: %v) expires at %s", queryType, domain, ttl, expiresAt.Format("2006-01-02 15:04:05"))
		}
	}
}

func updateNegativeDNSCache(queryType string, domain string) {
	updateDNSCache(queryType, domain, nil, nil, nil, negativeCacheTTL, true)
}

// LookupHostCached performs a host lookup with DNS caching
// Caches A/AAAA record lookups with a default 24-hour TTL
func LookupHostCached(hostname string) ([]string, error) {
	// Check cache first
	cachedAddrs, negative := getCachedDNSAddresses(hostname)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
	}
	if cachedAddrs != nil {
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] Using cached A records for %s", hostname)
		}
		return cachedAddrs, nil
	}

	if debugDNSCache {
		logging.Infof("[DNS-CACHE] Performing DNS A/AAAA lookup for %s", hostname)
	}

	// Perform actual lookup
	preferred, fallback := getDNSLookupPlanForName(hostname)
	addrs, err := lookupHostWithFallback(hostname, preferred, fallback)
	if err != nil || len(addrs) == 0 {
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] DNS A/AAAA lookup failed for %s: %v", hostname, err)
		}
		if err == nil {
			err = &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
		}
		updateNegativeDNSCache("A", hostname)
		return nil, err
	}

	// Cache with default TTL of 86400 seconds (1 day)
	updateDNSCache("A", hostname, nil, addrs, nil, 86400*time.Second, false)

	return addrs, nil
}

// LookupAddrCached performs a reverse DNS lookup with caching
// Caches PTR record lookups with a default 24-hour TTL
func LookupAddrCached(ipAddr string) ([]string, error) {
	// Check cache first
	cachedPTRs, negative := getCachedPTRRecords(ipAddr)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
	}
	if cachedPTRs != nil {
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] Using cached PTR records for %s", ipAddr)
		}
		return cachedPTRs, nil
	}

	if debugDNSCache {
		logging.Infof("[DNS-CACHE] Performing DNS PTR lookup for %s", ipAddr)
	}

	// Perform actual lookup
	preferred, fallback := getDNSLookupPlanForAddr()
	names, err := lookupAddrWithFallback(ipAddr, preferred, fallback)
	if err != nil || len(names) == 0 {
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] DNS PTR lookup failed for %s: %v", ipAddr, err)
		}
		if err == nil {
			err = &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
		}
		updateNegativeDNSCache("PTR", ipAddr)
		return nil, err
	}

	// Cache with default TTL of 86400 seconds (1 day)
	updateDNSCache("PTR", ipAddr, nil, nil, names, 86400*time.Second, false)

	return names, nil
}

// GetKrbSessionsJSON retrieves the cached Kerberos sessions as JSON.
func GetKrbSessionsJSON(cl *client.Client) (string, error) {
	if cl == nil {
		return "", fmt.Errorf("kerberos client is nil")
	}
	clientVal := reflect.ValueOf(cl)
	if clientVal.Kind() != reflect.Pointer || clientVal.IsNil() {
		return "", fmt.Errorf("kerberos client is invalid")
	}
	clientVal = clientVal.Elem()
	sessionsVal := clientVal.FieldByName("sessions")
	if !sessionsVal.IsValid() || sessionsVal.IsNil() {
		return "", fmt.Errorf("kerberos sessions not available")
	}
	if !sessionsVal.CanAddr() {
		return "", fmt.Errorf("kerberos sessions address unavailable")
	}
	sessionsVal = reflect.NewAt(sessionsVal.Type(), unsafe.Pointer(sessionsVal.UnsafeAddr())).Elem()
	method := sessionsVal.MethodByName("JSON")
	if !method.IsValid() {
		return "", fmt.Errorf("kerberos sessions JSON method not found")
	}
	results := method.Call(nil)
	if len(results) != 2 {
		return "", fmt.Errorf("kerberos sessions JSON returned unexpected results")
	}
	if !results[1].IsNil() {
		if err, ok := results[1].Interface().(error); ok {
			return "", err
		}
		return "", fmt.Errorf("kerberos sessions JSON returned error")
	}
	jsonStr, ok := results[0].Interface().(string)
	if !ok {
		return "", fmt.Errorf("kerberos sessions JSON returned non-string")
	}
	return jsonStr, nil
}

func GetKrbCacheJSON(cl *client.Client) (string, error) {
	if cl == nil {
		return "", fmt.Errorf("kerberos client is nil")
	}
	clientVal := reflect.ValueOf(cl)
	if clientVal.Kind() != reflect.Pointer || clientVal.IsNil() {
		return "", fmt.Errorf("kerberos client is invalid")
	}
	clientVal = clientVal.Elem()
	cacheVal := clientVal.FieldByName("cache")
	if !cacheVal.IsValid() || cacheVal.IsNil() {
		return "", fmt.Errorf("kerberos cache not available")
	}
	if !cacheVal.CanAddr() {
		return "", fmt.Errorf("kerberos cache address unavailable")
	}
	cacheVal = reflect.NewAt(cacheVal.Type(), unsafe.Pointer(cacheVal.UnsafeAddr())).Elem()
	method := cacheVal.MethodByName("JSON")
	if !method.IsValid() {
		return "", fmt.Errorf("kerberos cache JSON method not found")
	}
	results := method.Call(nil)
	if len(results) != 2 {
		return "", fmt.Errorf("kerberos cache JSON returned unexpected results")
	}
	if !results[1].IsNil() {
		if err, ok := results[1].Interface().(error); ok {
			return "", err
		}
		return "", fmt.Errorf("kerberos cache JSON returned error")
	}
	jsonStr, ok := results[0].Interface().(string)
	if !ok {
		return "", fmt.Errorf("kerberos cache JSON returned non-string")
	}
	return jsonStr, nil
}

func GetKrbTGTExpiry(cl *client.Client, realm string) (time.Time, bool) {
	jsonStr, err := GetKrbSessionsJSON(cl)
	if err != nil || jsonStr == "" {
		return time.Time{}, false
	}
	var sessions []struct {
		Realm   string    `json:"Realm"`
		EndTime time.Time `json:"EndTime"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &sessions); err != nil {
		return time.Time{}, false
	}
	for _, sess := range sessions {
		if strings.EqualFold(sess.Realm, realm) {
			return sess.EndTime, true
		}
	}
	return time.Time{}, false
}

func GetKrbTicketExpiry(cl *client.Client, spn string) (time.Time, bool) {
	jsonStr, err := GetKrbCacheJSON(cl)
	if err != nil || jsonStr == "" {
		return time.Time{}, false
	}
	var entries []struct {
		SPN     string    `json:"SPN"`
		EndTime time.Time `json:"EndTime"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &entries); err != nil {
		return time.Time{}, false
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.SPN, spn) {
			return entry.EndTime, true
		}
	}
	return time.Time{}, false
}

func FormatKrbExpiry(expiry time.Time) string {
	if expiry.IsZero() {
		return "unknown"
	}
	return expiry.UTC().Format(time.RFC3339)
}

func EnsureKrbRealm(cfg *krbconfig.Config, realm, kdc string) {
	if cfg == nil || realm == "" || kdc == "" {
		return
	}
	upperRealm := strings.ToUpper(realm)
	for i := range cfg.Realms {
		if strings.EqualFold(cfg.Realms[i].Realm, upperRealm) {
			for _, existing := range cfg.Realms[i].KDC {
				if existing == kdc {
					return
				}
			}
			cfg.Realms[i].KDC = append(cfg.Realms[i].KDC, kdc)
			return
		}
	}
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{
		Realm: upperRealm,
		KDC:   []string{kdc},
	})
}

func EnsureKrbTGSOptions(cfg *krbconfig.Config) {
	if cfg == nil {
		return
	}
	cfg.LibDefaults.Canonicalize = true
	if cfg.LibDefaults.RenewLifetime == 0 {
		if cfg.LibDefaults.TicketLifetime > 0 {
			cfg.LibDefaults.RenewLifetime = cfg.LibDefaults.TicketLifetime
		} else {
			cfg.LibDefaults.RenewLifetime = 24 * time.Hour
		}
	}
}

func stripSPNRealm(spn string) string {
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		return spn[:idx]
	}
	return spn
}

// ADClient represents a connected LDAP client for Active Directory operations.
type ADClient struct {
	conn       *ldap.Conn
	baseDN     string
	domain     string
	dnsDomain  string
	serverHost string // Track server hostname for Kerberos SPN
	pageSize   int
	useTLS     bool

	kerberosKeytab           string
	kerberosPrincipal        string
	kerberosServiceSPN       string
	kerberosKDCOverride      string
	kerberosKrbtgtKDCOverride string
	debugKrb5                bool
	debugGSSAPI              bool
	debugGSSAPISPNCandidates bool
	debugLDAP                bool

	// DNS resolver (injected, can be nil for backward compatibility)
	dnsResolver interface{} // dns.Resolver interface

	// Kerberos authenticator (injected, can be nil for backward compatibility)
	kerberosAuth interface{} // krb5.Authenticator interface

	// LDAP client (injected, can be nil for backward compatibility)
	ldapClient interface{} // ldap.Client interface
}

// Config holds LDAP connection configuration including server details and credentials.
type Config struct {
	Server       string
	BindDN       string
	BindPassword string
	BaseDN       string
	UseTLS       bool
	Domain       string
	DNSDomain    string
	PageSize     int
	// Kerberos/GSSAPI authentication (optional, takes precedence over BindDN/BindPassword)
	KerberosKeytab     string
	KerberosPrincipal  string
	KerberosServiceSPN string
	// Optional KDC overrides
	KerberosKDCOverride       string
	KerberosKrbtgtKDCOverride string
	// Debug flags
	DebugKrb5                bool // Enable detailed Kerberos dialog and packet logging
	DebugGSSAPI              bool // Enable detailed GSSAPI auth logging (LDAP server/SPN/ticket)
	DebugGSSAPISPNCandidates bool // Log GSSAPI SPN candidates
	DebugLDAP                bool // Enable LDAP request/response packet logging
	DebugDNSCache            bool // Enable DNS cache operations logging
	DebugDNSLookups          bool // Enable DNS lookup debug logging
	NegativeDNSCacheTTL      time.Duration
	DNSFallbackWait          time.Duration
}

// UserInfo contains Active Directory user information including POSIX attributes.
type UserInfo struct {
	Username      string
	UID           uint32
	GID           uint32
	Gecos         string
	HomeDirectory string
	Shell         string
	SID           string
	DN            string
}

// GroupInfo contains Active Directory group information including members.
type GroupInfo struct {
	Name    string
	GID     uint32
	SID     string
	Members []string
	DN      string
}

// TrustedDomainInfo describes a trusted domain entry for LIST_TRUSTDOM.
type TrustedDomainInfo struct {
	Domain    string
	DNSDomain string
	SID       string
	TrustType string
	Inbound   bool
	Outbound  bool
	Forest    bool
	Online    bool
}

// SiteSubnet describes an AD site subnet mapping.
type SiteSubnet struct {
	Site   string
	Subnet *net.IPNet
}

// NewADClient creates and connects a new Active Directory LDAP client.
// It establishes a connection and binds with the provided credentials.
// If Server is empty, attempts DNS SRV lookup for domain controllers.
// Supports both simple bind (BindDN/BindPassword) and GSSAPI (Kerberos).
func NewADClient(config Config) (*ADClient, error) {
	// Initialize DNS resolver from refactored pkg/dns
	dnsResolver := initializeDNSResolver(config)

	// Initialize Kerberos authenticator from refactored pkg/krb5
	kerberosAuth := initializeKerberosAuthenticator(config)

	server := config.Server
	pageSize := config.PageSize
	if pageSize <= 0 {
		pageSize = 1000
	}

	// Auto-discover DC via DNS SRV if server not specified
	if server == "" {
		if config.DNSDomain == "" {
			return nil, fmt.Errorf("either server or dns_domain must be specified")
		}
		// Use new DNS resolver for DC discovery
		discoveredServer, err := discoverDCWithResolver(config.DNSDomain, config.UseTLS, dnsResolver)
		if err != nil {
			return nil, fmt.Errorf("failed to discover domain controller: %v", err)
		}
		server = discoveredServer
		logging.Infof("Auto-discovered domain controller: %s", server)
	}

	// Ensure server URL has a scheme. Prefer ldap:// for GSSAPI.
	forceLDAP := config.KerberosKeytab != "" && config.KerberosPrincipal != ""
	server = normalizeLDAPURL(server, config.UseTLS, forceLDAP)

	// Extract hostname for Kerberos SPN
	serverHost := extractHostFromURL(server)

	var conn *ldap.Conn
	var err error

	if config.DebugLDAP {
		conn, err = dialLDAPWithCapture(server, config.UseTLS)
	} else if config.UseTLS {
		conn, err = ldap.DialURL("ldaps://" + strings.TrimPrefix(server, "ldap://"))
	} else {
		conn, err = ldap.DialURL(server)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to connect to LDAP: %v", err)
	}
	if config.DebugLDAP {
		logging.Infof("[LDAP] Packet capture enabled for %s", server)
	}

	// Authenticate: prefer GSSAPI if Kerberos config provided, otherwise simple bind
	if config.KerberosKeytab != "" && config.KerberosPrincipal != "" {
		// Use new Kerberos authenticator if available
		if kerberosAuth != nil {
			err = bindGSSAPIWithAuthenticator(conn, config, serverHost, kerberosAuth, dnsResolver)
		} else {
			// Fallback to legacy bindGSSAPI
			err = bindGSSAPI(conn, config, serverHost)
		}
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("failed to bind with GSSAPI: %v", err)
		}
		logging.Infof("Authenticated to AD LDAP with GSSAPI (principal: %s)", config.KerberosPrincipal)
	} else {
		// Simple bind with service account
		err = conn.Bind(config.BindDN, config.BindPassword)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("failed to bind: %v", err)
		}
		logging.Infof("Authenticated to AD LDAP with simple bind (DN: %s)", config.BindDN)
	}

	logging.Infof("Connected to AD LDAP server: %s", server)

	return &ADClient{
		conn:                     conn,
		baseDN:                   config.BaseDN,
		domain:                   config.Domain,
		dnsDomain:                config.DNSDomain,
		serverHost:               serverHost,
		pageSize:                 pageSize,
		useTLS:                   config.UseTLS,
		kerberosKeytab:           config.KerberosKeytab,
		kerberosPrincipal:        config.KerberosPrincipal,
		kerberosServiceSPN:       config.KerberosServiceSPN,
		kerberosKDCOverride:      config.KerberosKDCOverride,
		kerberosKrbtgtKDCOverride: config.KerberosKrbtgtKDCOverride,
		debugKrb5:                config.DebugKrb5,
		debugGSSAPI:              config.DebugGSSAPI,
		debugGSSAPISPNCandidates: config.DebugGSSAPISPNCandidates,
		debugLDAP:                config.DebugLDAP,
		dnsResolver:              dnsResolver,
		kerberosAuth:             kerberosAuth,
		ldapClient:               nil,
	}, nil
}

func normalizeLDAPURL(server string, useTLS bool, forceLDAP bool) string {
	if strings.HasPrefix(server, "ldap://") || strings.HasPrefix(server, "ldaps://") {
		return server
	}
	if forceLDAP {
		return "ldap://" + server
	}
	if useTLS {
		return "ldaps://" + server
	}
	return "ldap://" + server
}

// NewADClientWithResolver creates an ADClient with optional DNS resolver injection.
// This is the new constructor pattern for dependency injection.
// If resolver is nil, the ADClient will use legacy global DNS functions.
func NewADClientWithResolver(config Config, resolver interface{}) (*ADClient, error) {
	// For now, create the client using the legacy constructor and inject the resolver
	client, err := NewADClient(config)
	if err != nil {
		return nil, err
	}
	client.dnsResolver = resolver
	return client, nil
}

// NewADClientWithKerberos creates an ADClient with optional Kerberos authenticator injection.
// This allows using the extracted krb5.Authenticator for GSSAPI authentication.
// If authenticator is nil, the ADClient will use the legacy bindGSSAPI function.
func NewADClientWithKerberos(config Config, resolver interface{}, authenticator interface{}) (*ADClient, error) {
	// Create the client using the legacy constructor
	client, err := NewADClient(config)
	if err != nil {
		return nil, err
	}
	client.dnsResolver = resolver
	client.kerberosAuth = authenticator
	return client, nil
}

// NewADClientWithLDAP creates an ADClient with optional LDAP client, DNS resolver, and Kerberos authenticator injection.
// This is the full dependency injection constructor for Phase 3+ where all subsystems are injected.
// If any subsystem is nil, the ADClient will use legacy functions.
func NewADClientWithLDAP(config Config, resolver interface{}, authenticator interface{}, ldapClient interface{}) (*ADClient, error) {
	// Create the client using the legacy constructor
	client, err := NewADClient(config)
	if err != nil {
		return nil, err
	}
	if resolver != nil {
		client.dnsResolver = resolver
	}
	if authenticator != nil {
		client.kerberosAuth = authenticator
	}
	if ldapClient != nil {
		client.ldapClient = ldapClient
	}
	return client, nil
}

// Close closes the LDAP connection and releases associated resources.
func (c *ADClient) Close() {
	if c.conn != nil {
		c.conn.Close()
	}
}

// GetUserByName retrieves user information from Active Directory by username.
// It searches for the user and returns POSIX attributes, generating defaults if needed.
func (c *ADClient) GetUserByName(username string) (*UserInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username)),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("user not found: %s", username)
	}

	entry := sr.Entries[0]

	userInfo := &UserInfo{
		Username: entry.GetAttributeValue("sAMAccountName"),
		DN:       entry.DN,
	}

	// Try to get uidNumber, fallback to generating from SID
	if uidStr := entry.GetAttributeValue("uidNumber"); uidStr != "" {
		fmt.Sscanf(uidStr, "%d", &userInfo.UID)
	} else {
		// Generate UID from SID RID
		userInfo.UID = c.ridToUID(entry.GetAttributeValue("objectSid"))
	}

	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &userInfo.GID)
	} else {
		// Default primary group
		userInfo.GID = 10000
	}

	userInfo.Gecos = entry.GetAttributeValue("displayName")
	if userInfo.Gecos == "" {
		userInfo.Gecos = entry.GetAttributeValue("cn")
	}

	userInfo.HomeDirectory = entry.GetAttributeValue("unixHomeDirectory")
	if userInfo.HomeDirectory == "" {
		userInfo.HomeDirectory = fmt.Sprintf("/home/%s", strings.ToLower(username))
	}

	userInfo.Shell = entry.GetAttributeValue("loginShell")
	if userInfo.Shell == "" {
		userInfo.Shell = "/bin/bash"
	}

	userInfo.SID = c.extractSID(entry.GetAttributeValue("objectSid"))

	return userInfo, nil
}

// GetUserByUID retrieves user information from Active Directory by POSIX UID.
// Returns user details including username, home directory, and group memberships.
func (c *ADClient) GetUserByUID(uid uint32) (*UserInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(uidNumber=%d))", uid),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("user not found with uid: %d", uid)
	}

	entry := sr.Entries[0]
	return c.entryToUserInfo(entry), nil
}

// GetGroupByName retrieves group information from Active Directory by group name.
// Returns group details including GID, SID, and member list.
func (c *ADClient) GetGroupByName(groupname string) (*GroupInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(sAMAccountName=%s))", ldap.EscapeFilter(groupname)),
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("group not found: %s", groupname)
	}

	entry := sr.Entries[0]
	return c.entryToGroupInfo(entry), nil
}

// GetGroupByGID retrieves group information from Active Directory by POSIX GID.
// Returns group details including name, SID, and member DNs.
func (c *ADClient) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(gidNumber=%d))", gid),
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("group not found with gid: %d", gid)
	}

	entry := sr.Entries[0]
	return c.entryToGroupInfo(entry), nil
}

// AuthenticateUser performs PAM-style authentication against Active Directory.
// It binds to LDAP using the user's credentials to verify the password.
func (c *ADClient) AuthenticateUser(username, password string) error {
	// First get user DN
	userInfo, err := c.GetUserByName(username)
	if err != nil {
		return err
	}

	// Try to bind with user credentials
	err = c.conn.Bind(userInfo.DN, password)
	if err != nil {
		return fmt.Errorf("authentication failed: %v", err)
	}

	// Rebind with service account
	// Note: In production, you'd want a connection pool
	return nil
}

// ListUsers retrieves all user accounts from Active Directory.
// Returns a slice of UserInfo for all person objects with user class.
func (c *ADClient) ListUsers() ([]*UserInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=user)(objectCategory=person))",
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	entries, err := c.searchWithPaging(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	users := make([]*UserInfo, 0, len(entries))
	for _, entry := range entries {
		users = append(users, c.entryToUserInfo(entry))
	}

	return users, nil
}

// ListGroups retrieves all group objects from Active Directory.
// Returns a slice of GroupInfo with name, GID, and member information.
func (c *ADClient) ListGroups() ([]*GroupInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=group)",
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	entries, err := c.searchWithPaging(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	groups := make([]*GroupInfo, 0, len(entries))
	for _, entry := range entries {
		groups = append(groups, c.entryToGroupInfo(entry))
	}

	return groups, nil
}

func (c *ADClient) searchWithPaging(searchRequest *ldap.SearchRequest) ([]*ldap.Entry, error) {
	if c.pageSize <= 0 {
		sr, err := c.conn.Search(searchRequest)
		if err != nil {
			return nil, err
		}
		return sr.Entries, nil
	}

	entries := make([]*ldap.Entry, 0, c.pageSize)
	pagingControl := ldap.NewControlPaging(uint32(c.pageSize))

	for {
		searchRequest.Controls = []ldap.Control{pagingControl}
		sr, err := c.conn.Search(searchRequest)
		if err != nil {
			return nil, err
		}
		entries = append(entries, sr.Entries...)

		control := ldap.FindControl(sr.Controls, ldap.ControlTypePaging)
		pagingResult, ok := control.(*ldap.ControlPaging)
		if !ok || pagingResult == nil || len(pagingResult.Cookie) == 0 {
			break
		}
		pagingControl.SetCookie(pagingResult.Cookie)
	}

	return entries, nil
}

// Helper functions

func (c *ADClient) entryToUserInfo(entry *ldap.Entry) *UserInfo {
	userInfo := &UserInfo{
		Username: entry.GetAttributeValue("sAMAccountName"),
		DN:       entry.DN,
	}

	if uidStr := entry.GetAttributeValue("uidNumber"); uidStr != "" {
		fmt.Sscanf(uidStr, "%d", &userInfo.UID)
	} else {
		userInfo.UID = c.ridToUID(entry.GetAttributeValue("objectSid"))
	}

	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &userInfo.GID)
	} else {
		userInfo.GID = 10000
	}

	userInfo.Gecos = entry.GetAttributeValue("displayName")
	if userInfo.Gecos == "" {
		userInfo.Gecos = entry.GetAttributeValue("cn")
	}

	userInfo.HomeDirectory = entry.GetAttributeValue("unixHomeDirectory")
	if userInfo.HomeDirectory == "" {
		userInfo.HomeDirectory = fmt.Sprintf("/home/%s", strings.ToLower(userInfo.Username))
	}

	userInfo.Shell = entry.GetAttributeValue("loginShell")
	if userInfo.Shell == "" {
		userInfo.Shell = "/bin/bash"
	}

	userInfo.SID = c.extractSID(entry.GetAttributeValue("objectSid"))

	return userInfo
}

func (c *ADClient) entryToGroupInfo(entry *ldap.Entry) *GroupInfo {
	groupInfo := &GroupInfo{
		Name: entry.GetAttributeValue("sAMAccountName"),
		DN:   entry.DN,
	}

	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &groupInfo.GID)
	} else {
		groupInfo.GID = c.ridToGID(entry.GetAttributeValue("objectSid"))
	}

	groupInfo.Members = entry.GetAttributeValues("member")
	groupInfo.SID = c.extractSID(entry.GetAttributeValue("objectSid"))

	return groupInfo
}

func (c *ADClient) getRootDSE(attributes []string) (*ldap.Entry, error) {
	rootReq := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		attributes,
		nil,
	)

	rootRes, err := c.conn.Search(rootReq)
	if err != nil {
		return nil, fmt.Errorf("rootDSE search failed: %v", err)
	}
	if len(rootRes.Entries) == 0 {
		return nil, fmt.Errorf("rootDSE search returned no entries")
	}

	return rootRes.Entries[0], nil
}

func domainToBaseDN(domain string) string {
	parts := strings.Split(domain, ".")
	for i, part := range parts {
		parts[i] = "DC=" + part
	}
	return strings.Join(parts, ",")
}

func dnToDomain(dn string) string {
	if dn == "" {
		return ""
	}
	components := strings.Split(dn, ",")
	parts := make([]string, 0, len(components))
	for _, component := range components {
		component = strings.TrimSpace(component)
		if strings.HasPrefix(strings.ToLower(component), "dc=") {
			parts = append(parts, component[3:])
		}
	}
	return strings.Join(parts, ".")
}

func formatGUID(guidBytes []byte) string {
	if len(guidBytes) < 16 {
		return ""
	}
	data1 := binary.LittleEndian.Uint32(guidBytes[0:4])
	data2 := binary.LittleEndian.Uint16(guidBytes[4:6])
	data3 := binary.LittleEndian.Uint16(guidBytes[6:8])
	data4 := guidBytes[8:16]
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		data1, data2, data3,
		data4[0], data4[1], data4[2], data4[3], data4[4], data4[5], data4[6], data4[7])
}

// GetNetbiosName retrieves the NetBIOS domain name from AD configuration.
func (c *ADClient) GetNetbiosName() (string, error) {
	rootEntry, err := c.getRootDSE([]string{"defaultNamingContext", "configurationNamingContext"})
	if err != nil {
		return "", err
	}

	defaultNC := rootEntry.GetAttributeValue("defaultNamingContext")
	configNC := rootEntry.GetAttributeValue("configurationNamingContext")
	if defaultNC == "" || configNC == "" {
		return "", fmt.Errorf("missing naming contexts in rootDSE")
	}

	partitionsDN := "CN=Partitions," + configNC
	filter := fmt.Sprintf("(&(objectClass=crossRef)(nCName=%s))", ldap.EscapeFilter(defaultNC))
	partitionsReq := ldap.NewSearchRequest(
		partitionsDN,
		ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
		filter,
		[]string{"nETBIOSName"},
		nil,
	)

	partitionsRes, err := c.conn.Search(partitionsReq)
	if err != nil {
		return "", fmt.Errorf("partitions search failed: %v", err)
	}
	if len(partitionsRes.Entries) == 0 {
		return "", fmt.Errorf("no crossRef found for default naming context")
	}

	netbios := partitionsRes.Entries[0].GetAttributeValue("nETBIOSName")
	if netbios == "" {
		return "", fmt.Errorf("nETBIOSName is empty")
	}

	return netbios, nil
}

// GetDomainGUID retrieves the domain object GUID for the provided DNS domain.
// If dnsDomain is empty, it defaults to the client's base DN domain.
func (c *ADClient) GetDomainGUID(dnsDomain string) (string, error) {
	baseDN := c.baseDN
	if dnsDomain != "" {
		baseDN = domainToBaseDN(dnsDomain)
	}
	if baseDN == "" {
		return "", fmt.Errorf("base DN is not configured")
	}

	searchRequest := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=*)",
		[]string{"objectGUID"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("domain GUID search failed: %v", err)
	}
	if len(result.Entries) == 0 {
		return "", fmt.Errorf("domain GUID search returned no entries")
	}

	guidRaw := result.Entries[0].GetRawAttributeValue("objectGUID")
	guid := formatGUID(guidRaw)
	if guid == "" {
		return "", fmt.Errorf("domain GUID is empty")
	}

	return guid, nil
}

// GetTrustedDomainGUID connects to a trusted domain via DNS SRV discovery and fetches its domain GUID.
func (c *ADClient) GetTrustedDomainGUID(dnsDomain string) (string, error) {
	if dnsDomain == "" {
		return "", fmt.Errorf("trusted domain DNS name is empty")
	}
	if c.kerberosKeytab == "" || c.kerberosPrincipal == "" {
		return "", fmt.Errorf("kerberos credentials are required for trusted domain lookup")
	}
	if c.dnsDomain == "" {
		return "", fmt.Errorf("joined domain DNS name is empty")
	}

	server, err := discoverDC(dnsDomain, c.useTLS)
	if err != nil {
		return "", fmt.Errorf("failed to discover LDAP server for %s: %v", dnsDomain, err)
	}
	serverHost := extractHostFromURL(server)

	var conn *ldap.Conn
	if c.debugLDAP {
		conn, err = dialLDAPWithCapture(server, c.useTLS)
	} else if c.useTLS {
		conn, err = ldap.DialURL("ldaps://" + strings.TrimPrefix(server, "ldap://"))
	} else {
		conn, err = ldap.DialURL(server)
	}
	if err != nil {
		return "", fmt.Errorf("failed to connect to trusted LDAP %s: %v", server, err)
	}
	defer conn.Close()

	if err := c.bindGSSAPITrusted(conn, serverHost, dnsDomain); err != nil {
		return "", fmt.Errorf("failed to bind to trusted LDAP %s: %v", server, err)
	}

	client := &ADClient{
		conn:       conn,
		baseDN:     domainToBaseDN(dnsDomain),
		domain:     "",
		dnsDomain:  dnsDomain,
		serverHost: serverHost,
		pageSize:   c.pageSize,
	}

	return client.GetDomainGUID(dnsDomain)
}

// GetTrustedDomainSites lists the AD sites available in a trusted domain.
// Sites are domain-scoped, so this queries the trusted domain's own configuration partition.
func (c *ADClient) GetTrustedDomainSites(dnsDomain string) ([]string, error) {
	if dnsDomain == "" {
		return nil, fmt.Errorf("domain DNS name is required")
	}
	if c.kerberosKeytab == "" || c.kerberosPrincipal == "" {
		return nil, fmt.Errorf("kerberos credentials are required for trusted domain lookup")
	}
	if c.dnsDomain == "" {
		return nil, fmt.Errorf("joined domain DNS name is empty")
	}

	server, err := discoverDC(dnsDomain, c.useTLS)
	if err != nil {
		return nil, fmt.Errorf("failed to discover LDAP server for %s: %v", dnsDomain, err)
	}
	serverHost := extractHostFromURL(server)

	var conn *ldap.Conn
	if c.debugLDAP {
		conn, err = dialLDAPWithCapture(server, c.useTLS)
	} else if c.useTLS {
		conn, err = ldap.DialURL("ldaps://" + strings.TrimPrefix(server, "ldap://"))
	} else {
		conn, err = ldap.DialURL(server)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to connect to trusted LDAP %s: %v", server, err)
	}
	defer conn.Close()

	if err := c.bindGSSAPITrusted(conn, serverHost, dnsDomain); err != nil {
		return nil, fmt.Errorf("failed to bind to trusted LDAP %s: %v", server, err)
	}

	client := &ADClient{
		conn:       conn,
		baseDN:     domainToBaseDN(dnsDomain),
		domain:     "",
		dnsDomain:  dnsDomain,
		serverHost: serverHost,
		pageSize:   c.pageSize,
	}

	return client.ListSites()
}

// GetForestName retrieves the forest root DNS name via rootDSE.
func (c *ADClient) GetForestName() (string, error) {
	rootEntry, err := c.getRootDSE([]string{"rootDomainNamingContext"})
	if err != nil {
		return "", err
	}

	rootNC := rootEntry.GetAttributeValue("rootDomainNamingContext")
	forest := dnToDomain(rootNC)
	if forest == "" {
		return "", fmt.Errorf("root domain naming context is empty")
	}

	return forest, nil
}

// ListSites returns the Active Directory site names from the configuration partition.
func (c *ADClient) ListSites() ([]string, error) {
	rootEntry, err := c.getRootDSE([]string{"configurationNamingContext"})
	if err != nil {
		return nil, err
	}

	configNC := rootEntry.GetAttributeValue("configurationNamingContext")
	if configNC == "" {
		return nil, fmt.Errorf("configuration naming context is empty")
	}

	searchBase := "CN=Sites," + configNC
	searchRequest := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=site)",
		[]string{"cn"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("site search failed: %v", err)
	}

	sites := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		name := entry.GetAttributeValue("cn")
		if name != "" {
			sites = append(sites, name)
		}
	}
	sort.Strings(sites)

	return sites, nil
}

// ListSiteSubnets returns all AD site subnet mappings.
func (c *ADClient) ListSiteSubnets() ([]SiteSubnet, error) {
	rootEntry, err := c.getRootDSE([]string{"configurationNamingContext"})
	if err != nil {
		return nil, err
	}

	configNC := rootEntry.GetAttributeValue("configurationNamingContext")
	if configNC == "" {
		return nil, fmt.Errorf("configuration naming context is empty")
	}

	searchBase := "CN=Subnets,CN=Sites," + configNC
	searchRequest := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=subnet)",
		[]string{"cn", "siteObject"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("subnet search failed: %v", err)
	}

	entries := make([]SiteSubnet, 0, len(result.Entries))
	for _, entry := range result.Entries {
		cidr := entry.GetAttributeValue("cn")
		if cidr == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil || ipnet == nil {
			continue
		}

		siteDN := entry.GetAttributeValue("siteObject")
		siteName := parseSiteNameFromDN(siteDN)
		if siteName == "" {
			continue
		}

		entries = append(entries, SiteSubnet{Site: siteName, Subnet: ipnet})
	}

	return entries, nil
}

// DetectClientSiteBySubnet determines the client site by matching the IP to known subnets.
func (c *ADClient) DetectClientSiteBySubnet(ip net.IP) (string, error) {
	if ip == nil {
		return "", fmt.Errorf("client IP is empty")
	}
	clientIP := ip.To4()
	if clientIP == nil {
		return "", fmt.Errorf("client IP is not IPv4")
	}

	subnets, err := c.ListSiteSubnets()
	if err != nil {
		return "", err
	}

	bestSite := ""
	bestMask := -1
	for _, subnet := range subnets {
		if subnet.Subnet == nil || subnet.Subnet.IP.To4() == nil {
			continue
		}
		if subnet.Subnet.Contains(clientIP) {
			ones, _ := subnet.Subnet.Mask.Size()
			if ones > bestMask {
				bestMask = ones
				bestSite = subnet.Site
			}
		}
	}

	if bestSite == "" {
		return "", fmt.Errorf("no matching site subnet for %s", clientIP.String())
	}

	return bestSite, nil
}

func parseSiteNameFromDN(dn string) string {
	if dn == "" {
		return ""
	}
	parts := strings.SplitN(dn, ",", 2)
	if len(parts) == 0 {
		return ""
	}
	cn := parts[0]
	if !strings.HasPrefix(strings.ToLower(cn), "cn=") {
		return ""
	}
	return cn[3:]
}

// GetClientSiteName retrieves the client's site name via rootDSE.
func (c *ADClient) GetClientSiteName() (string, error) {
	rootEntry, err := c.getRootDSE([]string{"msDS-SiteName"})
	if err != nil {
		return "", err
	}

	site := rootEntry.GetAttributeValue("msDS-SiteName")
	if site == "" {
		return "", fmt.Errorf("msDS-SiteName is empty")
	}

	return site, nil
}

// GetClientSiteWithFallback attempts to detect the client's site using multiple methods:
// 1. CLDAP ping to the connected DC (UDP-based, fastest, least invasive)
// 2. LDAP rootDSE query (TCP-based, more reliable but slower)
//
// The CLDAP method sends a NETLOGON ping which tells the DC to identify the client's
// site based on the client's source IP address. This is how Windows clients typically
// detect their site.
//
// The LDAP fallback queries the msDS-SiteName attribute which represents where this
// AD client connection endpoint is located (not necessarily the client's actual site).
func (c *ADClient) GetClientSiteWithFallback(clientAddr string) (string, string, error) {
	// Method 1: Try CLDAP ping (returns method used and site name)
	if c.serverHost != "" {
		site, err := c.GetClientSiteViaCLDAP(c.serverHost, clientAddr)
		if err == nil && site != "" {
			return "CLDAP", site, nil
		}
		// Log CLDAP attempt but continue to LDAP fallback
		logging.Infof("CLDAP site detection failed: %v, falling back to LDAP", err)
	}

	// Method 2: Fall back to LDAP rootDSE query
	site, err := c.GetClientSiteName()
	if err == nil && site != "" {
		return "LDAP", site, nil
	}

	return "", "", fmt.Errorf("site detection failed: CLDAP unavailable, LDAP query returned: %v", err)
}

// GetDomainSID retrieves the domain SID from the base DN entry.
func (c *ADClient) GetDomainSID() (string, error) {
	if c.baseDN == "" {
		return "", fmt.Errorf("base DN is not configured")
	}

	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=*)",
		[]string{"objectSid"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("domain SID search failed: %v", err)
	}
	if len(result.Entries) == 0 {
		return "", fmt.Errorf("domain SID search returned no entries")
	}

	sid := c.extractSID(result.Entries[0].GetAttributeValue("objectSid"))
	if sid == "" {
		return "", fmt.Errorf("domain SID is empty")
	}

	return sid, nil
}

// GetComputerSID retrieves the SID for the joined computer account.
func (c *ADClient) GetComputerSID(hostname string) (string, error) {
	if c.baseDN == "" {
		return "", fmt.Errorf("base DN is not configured")
	}
	if hostname == "" {
		return "", fmt.Errorf("hostname is empty")
	}

	account := strings.ToUpper(hostname) + "$"
	filter := fmt.Sprintf("(&(objectClass=computer)(sAMAccountName=%s))", ldap.EscapeFilter(account))
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("computer SID search failed: %v", err)
	}
	if len(result.Entries) == 0 {
		return "", fmt.Errorf("computer account not found for %s", account)
	}

	sid := c.extractSID(result.Entries[0].GetAttributeValue("objectSid"))
	if sid == "" {
		return "", fmt.Errorf("computer SID is empty")
	}

	return sid, nil
}

// extractSID converts binary SID to string representation
func (c *ADClient) extractSID(sidBytes string) string {
	if sidBytes == "" {
		return ""
	}
	data := []byte(sidBytes)
	if len(data) < 8 {
		return ""
	}

	revision := data[0]
	subCount := int(data[1])
	if len(data) < 8+(subCount*4) {
		return ""
	}

	identifierAuthority := uint64(0)
	for i := 0; i < 6; i++ {
		identifierAuthority = (identifierAuthority << 8) | uint64(data[2+i])
	}

	parts := make([]string, 0, 2+subCount)
	parts = append(parts, fmt.Sprintf("S-%d-%d", revision, identifierAuthority))
	for i := 0; i < subCount; i++ {
		offset := 8 + i*4
		subAuth := binary.LittleEndian.Uint32(data[offset : offset+4])
		parts = append(parts, fmt.Sprintf("%d", subAuth))
	}

	return strings.Join(parts, "-")
}

// ridToUID converts RID to UID (simple algorithm)
func (c *ADClient) ridToUID(sidBytes string) uint32 {
	// In production, extract RID from SID and map to UID range
	// For now, return a value in the typical AD range
	return 10000
}

// ridToGID converts RID to GID
func (c *ADClient) ridToGID(sidBytes string) uint32 {
	return 10000
}

// GetUserGroups returns all groups that a user is a member of.
// It queries the memberOf attribute and returns GIDs for POSIX-enabled groups only.
func (c *ADClient) GetUserGroups(username string) ([]uint32, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username))
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"memberOf"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("group search failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("user not found: %s", username)
	}

	memberOfDNs := result.Entries[0].GetAttributeValues("memberOf")
	if len(memberOfDNs) == 0 {
		// User is not a member of any groups
		return []uint32{}, nil
	}

	var gids []uint32
	for _, groupDN := range memberOfDNs {
		// Look up each group to get its GID (only POSIX groups with gidNumber)
		groupFilter := fmt.Sprintf("(distinguishedName=%s)", ldap.EscapeFilter(groupDN))
		groupSearchRequest := ldap.NewSearchRequest(
			c.baseDN,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0,
			0,
			false,
			groupFilter,
			[]string{"gidNumber"},
			nil,
		)

		groupResult, err := c.conn.Search(groupSearchRequest)
		if err != nil {
			continue
		}

		if len(groupResult.Entries) > 0 {
			entry := groupResult.Entries[0]
			// Only include groups that have gidNumber set (POSIX groups)
			if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
				var gid uint32
				fmt.Sscanf(gidStr, "%d", &gid)
				gids = append(gids, gid)
			}
		}
	}

	return gids, nil
}

// GetUserBySID looks up user information by Windows SID.
func (c *ADClient) GetUserBySID(sid string) (*UserInfo, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "unixHomeDirectory", "loginShell", "objectSid", "cn", "displayName"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("user SID search failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("user not found with SID: %s", sid)
	}

	return c.entryToUserInfo(result.Entries[0]), nil
}

// LookupSID converts a Windows SID string to a name.
// Returns the account name and type (1=user, 2=group).
func (c *ADClient) LookupSID(sid string) (name string, accountType int, err error) {
	// Try user first
	filter := fmt.Sprintf("(objectSid=%s)", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"sAMAccountName", "objectClass"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return "", 0, fmt.Errorf("SID lookup failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return "", 0, fmt.Errorf("SID not found: %s", sid)
	}

	entry := result.Entries[0]
	name = entry.GetAttributeValue("sAMAccountName")

	// Determine type based on objectClass
	objectClasses := entry.GetAttributeValues("objectClass")
	accountType = 0
	for _, class := range objectClasses {
		if class == "user" {
			accountType = 1
			break
		} else if class == "group" {
			accountType = 2
			break
		}
	}

	return name, accountType, nil
}

// LookupName converts an account name to a Windows SID string.
// Searches for both users and groups.
func (c *ADClient) LookupName(name string) (sid string, accountType int, err error) {
	filter := fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(name))
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid", "objectClass"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return "", 0, fmt.Errorf("name lookup failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return "", 0, fmt.Errorf("name not found: %s", name)
	}

	entry := result.Entries[0]
	sid = c.extractSID(entry.GetAttributeValue("objectSid"))

	// Determine type based on objectClass
	objectClasses := entry.GetAttributeValues("objectClass")
	accountType = 0
	for _, class := range objectClasses {
		if class == "user" {
			accountType = 1
			break
		} else if class == "group" {
			accountType = 2
			break
		}
	}

	return sid, accountType, nil
}

// SIDToUID converts a Windows SID to a Unix UID.
// This looks up the user's uidNumber attribute or derives it from the SID RID.
func (c *ADClient) SIDToUID(sid string) (uint32, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"uidNumber", "objectSid"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return 0, fmt.Errorf("SID to UID conversion failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return 0, fmt.Errorf("user SID not found: %s", sid)
	}

	entry := result.Entries[0]
	if uidStr := entry.GetAttributeValue("uidNumber"); uidStr != "" {
		var uid uint32
		fmt.Sscanf(uidStr, "%d", &uid)
		return uid, nil
	}

	// Fall back to RID-based conversion
	return c.ridToUID(entry.GetAttributeValue("objectSid")), nil
}

// SIDToGID converts a Windows SID to a Unix GID.
// This looks up the group's gidNumber attribute or derives it from the SID RID.
func (c *ADClient) SIDToGID(sid string) (uint32, error) {
	filter := fmt.Sprintf("(&(objectClass=group)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"gidNumber", "objectSid"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return 0, fmt.Errorf("SID to GID conversion failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return 0, fmt.Errorf("group SID not found: %s", sid)
	}

	entry := result.Entries[0]
	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		var gid uint32
		fmt.Sscanf(gidStr, "%d", &gid)
		return gid, nil
	}

	// Fall back to RID-based conversion
	return c.ridToGID(entry.GetAttributeValue("objectSid")), nil
}

// UIDToSID converts a Unix UID to a Windows SID.
// This looks up the user by uidNumber and returns their objectSid.
func (c *ADClient) UIDToSID(uid uint32) (string, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(uidNumber=%d))", uid)
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("UID to SID conversion failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return "", fmt.Errorf("user with UID %d not found", uid)
	}

	return c.extractSID(result.Entries[0].GetAttributeValue("objectSid")), nil
}

// GIDToSID converts a Unix GID to a Windows SID.
// This looks up the group by gidNumber and returns their objectSid.
func (c *ADClient) GIDToSID(gid uint32) (string, error) {
	filter := fmt.Sprintf("(&(objectClass=group)(gidNumber=%d))", gid)
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("GID to SID conversion failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return "", fmt.Errorf("group with GID %d not found", gid)
	}

	return c.extractSID(result.Entries[0].GetAttributeValue("objectSid")), nil
}

// ListTrustedDomains returns trusted domain details from Active Directory.
func (c *ADClient) ListTrustedDomains() ([]TrustedDomainInfo, error) {
	if c.baseDN == "" {
		return nil, fmt.Errorf("base DN is not configured")
	}

	searchBase := "CN=System," + c.baseDN
	searchRequest := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=trustedDomain)",
		[]string{"flatName", "trustPartner", "securityIdentifier", "trustType", "trustAttributes", "trustDirection", "trustState"},
		nil,
	)

	result, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("trusted domain search failed: %v", err)
	}

	entries := make([]TrustedDomainInfo, 0, len(result.Entries))
	for _, entry := range result.Entries {
		domain := entry.GetAttributeValue("flatName")
		if domain == "" {
			continue
		}
		dnsDomain := entry.GetAttributeValue("trustPartner")
		sid := c.extractSID(entry.GetAttributeValue("securityIdentifier"))

		trustType := parseLDAPInt(entry.GetAttributeValue("trustType"))
		trustAttrs := parseLDAPInt(entry.GetAttributeValue("trustAttributes"))
		trustDir := parseLDAPInt(entry.GetAttributeValue("trustDirection"))
		trustState := parseLDAPInt(entry.GetAttributeValue("trustState"))

		inbound := trustDir&1 != 0
		outbound := trustDir&2 != 0
		forest := trustAttrs&(trustAttrForestTransitive|trustAttrWithinForest) != 0

		// Determine online status from trustState
		// If trustState is not present (returns 0), domain is considered offline
		// Otherwise, check if it's explicitly marked untrusted (0x03 = untrusted/offline)
		online := trustState != 0 && trustState != 0x03

		entries = append(entries, TrustedDomainInfo{
			Domain:    domain,
			DNSDomain: dnsDomain,
			SID:       sid,
			TrustType: formatTrustType(trustType, forest, c.domain),
			Inbound:   inbound,
			Outbound:  outbound,
			Forest:    forest,
			Online:    online,
		})
	}

	return entries, nil
}

const (
	trustAttrForestTransitive = 0x00000008
	trustAttrWithinForest     = 0x00000020
)

func parseLDAPInt(value string) int {
	if value == "" {
		return 0
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}
	return parsed
}

func formatTrustType(trustType int, forest bool, localDomain string) string {
	if forest {
		if localDomain != "" {
			return fmt.Sprintf("Routed (via %s)", localDomain)
		}
		return "Routed"
	}
	if trustType == 1 {
		return "External"
	}
	if trustType == 2 {
		return "Forest"
	}
	return "Trusted"
}

// discoverDC attempts to discover a domain controller via DNS SRV records.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// Results are cached with TTL support - cache is refreshed if half the TTL has passed.
func discoverDC(dnsDomain string, useTLS bool) (string, error) {
	// Always use LDAP SRV record for discovery (Microsoft AD standard)
	service := "_ldap._tcp.dc._msdcs." + dnsDomain

	// Check cache first
	cachedRecords, negative := getCachedDNSEntry("SRV", service)
	var addrs []*net.SRV
	var err error

	if negative {
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] Negative cache hit (SRV): %s", service)
		}
		port := "389"
		if useTLS {
			port = "636"
		}
		return fmt.Sprintf("ldap://%s:%s", dnsDomain, port), nil
	}

	if cachedRecords != nil {
		addrs = cachedRecords
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] Using cached DNS SRV records for %s", service)
		}
	} else {
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] Performing DNS SRV lookup for %s", service)
		}
		preferred, fallback := getDNSLookupPlanForName(service)
		_, addrs, err = lookupSRVWithFallback(service, preferred, fallback)
		if err != nil || len(addrs) == 0 {
			// Fallback: try to connect directly to domain name
			if debugDNSCache {
				logging.Infof("[DNS-CACHE] DNS SRV lookup failed for %s, trying direct connection: %v", service, err)
			}
			updateNegativeDNSCache("SRV", service)
			port := "389"
			if useTLS {
				port = "636"
			}
			return fmt.Sprintf("ldap://%s:%s", dnsDomain, port), nil
		}
		// Cache with default TTL of 86400 seconds (1 day) - typical DNS TTL
		updateDNSCache("SRV", service, addrs, nil, nil, 86400*time.Second, false)
		updateDomainDNSServersFromSRV(dnsDomain, addrs)
	}

	router := getDomainRouter(dnsDomain)
	router.UpdateDomainSRV(addrs, resolveDCIPs)
	updateRouterSite(dnsDomain, router)

	selected, ok := router.GetPreferredDC()
	if !ok {
		selected, ok = router.GetDC()
	}
	if !ok || selected.FQDN == "" {
		port := "389"
		if useTLS {
			port = "636"
		}
		return fmt.Sprintf("ldap://%s:%s", dnsDomain, port), nil
	}

	port := "389"
	if useTLS {
		port = "636"
	}

	serverURL := fmt.Sprintf("ldap://%s:%s", selected.FQDN, port)
	return serverURL, nil
}

// discoverKDC attempts to discover a Kerberos KDC via DNS SRV records.
// It queries for _kerberos._tcp.dc._msdcs.DOMAIN SRV records and returns the first available KDC.
// Results are cached with TTL support - cache is refreshed if half the TTL has passed.
func discoverKDC(dnsDomain string) (string, error) {
	service := "_kerberos._tcp.dc._msdcs." + dnsDomain

	// Check cache first
	cachedRecords, negative := getCachedDNSEntry("SRV", service)
	var addrs []*net.SRV
	var err error

	if negative {
		return "", fmt.Errorf("DNS SRV lookup failed for %s: cached negative response", service)
	}

	if cachedRecords != nil {
		addrs = cachedRecords
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] Using cached DNS SRV records for %s", service)
		}
	} else {
		if debugDNSCache {
			logging.Infof("[DNS-CACHE] Performing DNS SRV lookup for %s", service)
		}
		preferred, fallback := getDNSLookupPlanForName(service)
		_, addrs, err = lookupSRVWithFallback(service, preferred, fallback)
		if err != nil || len(addrs) == 0 {
			if debugDNSCache {
				logging.Infof("[DNS-CACHE] DNS SRV lookup failed for %s: %v", service, err)
			}
			updateNegativeDNSCache("SRV", service)
			return "", fmt.Errorf("DNS SRV lookup failed for %s: %v", service, err)
		}
		// Cache with default TTL of 86400 seconds (1 day) - typical DNS TTL
		updateDNSCache("SRV", service, addrs, nil, nil, 86400*time.Second, false)
		updateDomainDNSServersFromSRV(dnsDomain, addrs)
	}

	router := getDomainRouter(dnsDomain)
	router.UpdateDomainSRV(addrs, resolveDCIPs)
	updateRouterSite(dnsDomain, router)

	selected, ok := router.GetPreferredDC()
	if !ok {
		selected, ok = router.GetDC()
	}
	if !ok || selected.FQDN == "" {
		return "", fmt.Errorf("no KDC candidates available for %s", dnsDomain)
	}

	return fmt.Sprintf("%s:%d", selected.FQDN, 88), nil
}

// bindGSSAPI performs GSSAPI/Kerberos authentication to LDAP.
// It loads the keytab, discovers KDCs, and uses SASL GSSAPI mechanism.
func bindGSSAPI(conn *ldap.Conn, cfg Config, serverHost string) error {
	logging.Infof("[BIND-GSSAPI] Starting GSSAPI authentication for realm: %s", cfg.DNSDomain)
	// Discover KDC via DNS SRV, but prefer the LDAP server host when explicit
	kdcAddr, err := discoverKDC(cfg.DNSDomain)
	if err != nil {
		return fmt.Errorf("failed to discover KDC: %v", err)
	}
	logging.Infof("Auto-discovered KDC: %s", kdcAddr)
	if cfg.KerberosKDCOverride != "" {
		kdcAddr = cfg.KerberosKDCOverride
		logging.Infof("Using Kerberos KDC override: %s", kdcAddr)
	} else if cfg.Server != "" && serverHost != "" {
		kdcAddr = fmt.Sprintf("%s:88", serverHost)
		logging.Infof("Using LDAP server as KDC: %s", kdcAddr)
	}

	// Parse principal name (e.g., "user@REALM" -> "user", "REALM")
	realm := strings.ToUpper(cfg.DNSDomain)
	principalRealm := ""
	if idx := strings.Index(cfg.KerberosPrincipal, "@"); idx != -1 {
		principalRealm = cfg.KerberosPrincipal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = realm
	}

	krb5Cfg := krb5.Config{
		Keytab:                   cfg.KerberosKeytab,
		Principal:                cfg.KerberosPrincipal,
		ServiceSPN:               cfg.KerberosServiceSPN,
		DNSDomain:                cfg.DNSDomain,
		Domain:                   cfg.Domain,
		DebugKrb5:                cfg.DebugKrb5,
		DebugGSSAPI:              cfg.DebugGSSAPI,
		DebugGSSAPISPNCandidates: cfg.DebugGSSAPISPNCandidates,
	}

	krb5Service := krb5.DefaultService()
	krb5Service.Configure(krb5.ServiceOptions{
		DebugKrb5:                cfg.DebugKrb5,
		DebugGSSAPI:              cfg.DebugGSSAPI,
		DebugGSSAPISPNCandidates: cfg.DebugGSSAPISPNCandidates,
	})

	replaceKDC := cfg.KerberosKDCOverride != "" || (cfg.Server != "" && serverHost != "")
	krbClient, fromCache, err := krb5Service.GetOrCreateClient(krb5Cfg, kdcAddr, replaceKDC)
	if err != nil {
		return fmt.Errorf("failed to initialize kerberos client: %v", err)
	}

	cacheKey := krb5Service.CacheKey(cfg.KerberosPrincipal, cfg.KerberosKeytab)
	if err := krb5Service.EnsureLogin(krbClient, cacheKey, cfg.KerberosPrincipal, principalRealm, kdcAddr, fromCache); err != nil {
		return err
	}

	// Build LDAP service principal name (allow override when using aliases)
	spnCandidates := []string{}
	if cfg.KerberosServiceSPN != "" {
		spn := cfg.KerberosServiceSPN
		spnCandidates = append(spnCandidates, spn)
		if !strings.Contains(spn, "@") {
			spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", spn, realm))
		}
	} else {
		shortHost := strings.Split(serverHost, ".")[0]
		spnCandidates = append(spnCandidates,
			fmt.Sprintf("ldap/%s", serverHost),
			fmt.Sprintf("ldap/%s", shortHost),
			fmt.Sprintf("host/%s", serverHost),
			fmt.Sprintf("host/%s", shortHost),
		)
		if cfg.Domain != "" {
			spnCandidates = append(spnCandidates,
				fmt.Sprintf("ldap/%s/%s", serverHost, cfg.Domain),
				fmt.Sprintf("ldap/%s/%s", shortHost, cfg.Domain),
				fmt.Sprintf("host/%s/%s", serverHost, cfg.Domain),
				fmt.Sprintf("host/%s/%s", shortHost, cfg.Domain),
			)
		}
		baseCandidates := append([]string(nil), spnCandidates...)
		for _, candidate := range baseCandidates {
			if !strings.Contains(candidate, "@") {
				spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", candidate, realm))
			}
		}
	}

	logging.Infof("Performing GSSAPI bind with principal %s", cfg.KerberosPrincipal)
	if cfg.DebugGSSAPI {
		logging.Infof("[GSSAPI] Target LDAP server: %s", serverHost)
	}
	if cfg.DebugGSSAPISPNCandidates {
		logging.Infof("[GSSAPI] SPN candidates: %s", strings.Join(spnCandidates, ", "))
	}

	// Enable LDAP debug logging if requested
	if cfg.DebugLDAP {
		conn.Debug = true
		logging.Info("[LDAP] Packet logging enabled")
	}

	// Perform GSSAPI SASL bind using go-ldap's built-in support
	// This handles the full RFC 4752 SASL GSSAPI mechanism:
	// - AP-REQ/AP-REP exchange
	// - GSS-API token wrapping
	// - SASL security layer negotiation
	var lastErr error
	for _, spn := range spnCandidates {
		logging.Infof("[GSSAPI] Attempting bind to %s", spn)
		ticketSPN := stripSPNRealm(spn)
		if cfg.DebugKrb5 {
			logging.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", ticketSPN, kdcAddr)
		}
		ticket, ekey, fromTicketCache, err := krb5Service.GetServiceTicket(krbClient, ticketSPN, "")
		if err != nil {
			lastErr = err
			if !strings.Contains(err.Error(), "KDC_ERR_S_PRINCIPAL_UNKNOWN") {
				break
			}
			logging.Infof("[GSSAPI] SPN not found in KDC database: %s", ticketSPN)
			continue
		}
		if cfg.DebugKrb5 {
			expiry, _ := GetKrbTicketExpiry(krbClient, ticketSPN)
			logging.Infof("[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)", ticketSPN, ticket.Realm, ticket.EncPart.EType, ticket.EncPart.KVNO, FormatKrbExpiry(expiry))
		}
		if fromTicketCache && cfg.DebugKrb5 {
			logging.Infof("[KRB5] Using cached service ticket for %s", ticketSPN)
		}

		gssapiClient := krb5.NewGSSAPIClient(krbClient, ticket, ekey, cfg.DebugGSSAPI)
		if cfg.DebugGSSAPI && !cfg.DebugKrb5 {
			logging.Infof("[KRB5] Ticket details: realm=%s sname=%s etype=%d kvno=%d", ticket.Realm, ticket.SName.PrincipalNameString(), ticket.EncPart.EType, ticket.EncPart.KVNO)
		}
		lastErr = conn.GSSAPIBindRequestWithAPOptions(gssapiClient, &ldap.GSSAPIBindRequest{
			ServicePrincipalName: spn,
			AuthZID:              "",
		}, []int{flags.APOptionMutualRequired})
		if lastErr == nil {
			logging.Infof("Successfully authenticated to AD LDAP with GSSAPI (%s)", spn)
			return nil
		}
		break
	}
	if lastErr != nil {
		return fmt.Errorf("GSSAPI bind failed: %v", lastErr)
	}

	return fmt.Errorf("GSSAPI bind failed: unknown error")
}

func (c *ADClient) bindGSSAPITrusted(conn *ldap.Conn, serverHost, targetDomain string) error {
	joinedDomain := c.dnsDomain
	joinedRealm := strings.ToUpper(joinedDomain)
	principalRealm := ""
	if idx := strings.Index(c.kerberosPrincipal, "@"); idx != -1 {
		principalRealm = c.kerberosPrincipal[idx+1:]
	}
	if principalRealm != "" {
		joinedRealm = principalRealm
	}

	targetRealm := strings.ToUpper(targetDomain)
	kdcJoined, err := discoverKDC(joinedDomain)
	if err != nil {
		return fmt.Errorf("failed to discover KDC for %s: %v", joinedDomain, err)
	}
	kdcTarget, err := discoverKDC(targetDomain)
	if err != nil {
		return fmt.Errorf("failed to discover KDC for %s: %v", targetDomain, err)
	}
	logging.Infof("[KRB5] Auto-discovered KDC for %s: %s", joinedDomain, kdcJoined)
	logging.Infof("[KRB5] Auto-discovered KDC for %s: %s", targetDomain, kdcTarget)
	if c.kerberosKDCOverride != "" {
		kdcJoined = c.kerberosKDCOverride
		logging.Infof("[KRB5] Using Kerberos KDC override for joined domain: %s", kdcJoined)
	}

	principalRealm = ""
	if idx := strings.Index(c.kerberosPrincipal, "@"); idx != -1 {
		principalRealm = c.kerberosPrincipal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = joinedRealm
	}

	krb5Cfg := krb5.Config{
		Keytab:                   c.kerberosKeytab,
		Principal:                c.kerberosPrincipal,
		ServiceSPN:               c.kerberosServiceSPN,
		DNSDomain:                c.dnsDomain,
		Domain:                   c.domain,
		DebugKrb5:                c.debugKrb5,
		DebugGSSAPI:              c.debugGSSAPI,
		DebugGSSAPISPNCandidates: c.debugGSSAPISPNCandidates,
	}

	krb5Service := krb5.DefaultService()
	krb5Service.Configure(krb5.ServiceOptions{
		DebugKrb5:                c.debugKrb5,
		DebugGSSAPI:              c.debugGSSAPI,
		DebugGSSAPISPNCandidates: c.debugGSSAPISPNCandidates,
	})

	replaceKDC := c.kerberosKDCOverride != ""
	krbClient, fromCache, err := krb5Service.GetOrCreateClient(krb5Cfg, kdcJoined, replaceKDC)
	if err != nil {
		return fmt.Errorf("failed to initialize kerberos client: %v", err)
	}

	cacheKey := krb5Service.CacheKey(c.kerberosPrincipal, c.kerberosKeytab)
	if err := krb5Service.EnsureLogin(krbClient, cacheKey, c.kerberosPrincipal, principalRealm, kdcJoined, fromCache); err != nil {
		return err
	}
	krb5Service.EnsureRealmKDC(krbClient, targetRealm, kdcTarget, false)

	crossRealmTGT := fmt.Sprintf("krbtgt/%s@%s", targetRealm, joinedRealm)
	crossRealmSPN := stripSPNRealm(crossRealmTGT)
	krbtgtKDC := kdcJoined
	if c.kerberosKrbtgtKDCOverride != "" {
		krbtgtKDC = c.kerberosKrbtgtKDCOverride
	}
	if c.debugKrb5 {
		source := "joined-domain"
		if c.kerberosKrbtgtKDCOverride != "" {
			source = "override"
		}
		logging.Infof("[KRB5] krbtgt KDC selected: %s (source: %s)", krbtgtKDC, source)
		logging.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", crossRealmSPN, krbtgtKDC)
	}
	if _, _, _, err := krb5Service.GetServiceTicket(krbClient, crossRealmSPN, krbtgtKDC); err != nil {
		return fmt.Errorf("failed to get cross-realm TGT %s: %v", crossRealmTGT, err)
	}
	if c.debugKrb5 {
		expiry, _ := GetKrbTicketExpiry(krbClient, crossRealmSPN)
		logging.Infof("[KRB5] TGS-REP spn=%s realm=%s (expires: %s)", crossRealmSPN, joinedRealm, FormatKrbExpiry(expiry))
	}
	logging.Infof("[KRB5] Acquired cross-realm TGT: %s", crossRealmTGT)

	spnCandidates := []string{}
	if c.kerberosServiceSPN != "" {
		spn := c.kerberosServiceSPN
		if !strings.Contains(spn, "@") {
			spn = fmt.Sprintf("%s@%s", spn, targetRealm)
		}
		spnCandidates = append(spnCandidates, spn)
	} else {
		shortHost := strings.Split(serverHost, ".")[0]
		base := []string{
			fmt.Sprintf("ldap/%s", serverHost),
			fmt.Sprintf("ldap/%s", shortHost),
			fmt.Sprintf("host/%s", serverHost),
			fmt.Sprintf("host/%s", shortHost),
		}
		if c.domain != "" {
			base = append(base,
				fmt.Sprintf("ldap/%s/%s", serverHost, c.domain),
				fmt.Sprintf("ldap/%s/%s", shortHost, c.domain),
				fmt.Sprintf("host/%s/%s", serverHost, c.domain),
				fmt.Sprintf("host/%s/%s", shortHost, c.domain),
			)
		}
		for _, candidate := range base {
			spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", candidate, targetRealm))
		}
	}

	logging.Infof("[GSSAPI] Target LDAP server: %s", serverHost)
	if c.debugGSSAPISPNCandidates {
		logging.Infof("[GSSAPI] SPN candidates: %s", strings.Join(spnCandidates, ", "))
	}

	if c.debugLDAP {
		conn.Debug = true
		logging.Info("[LDAP] Packet logging enabled")
	}

	var lastErr error
	for _, spn := range spnCandidates {
		logging.Infof("[GSSAPI] Attempting bind to %s", spn)
		ticketSPN := stripSPNRealm(spn)
		if c.debugKrb5 {
			logging.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", ticketSPN, kdcTarget)
		}
		ticket, ekey, fromTicketCache, err := krb5Service.GetServiceTicket(krbClient, ticketSPN, "")
		if err != nil {
			lastErr = err
			if !strings.Contains(err.Error(), "KDC_ERR_S_PRINCIPAL_UNKNOWN") {
				break
			}
			logging.Infof("[GSSAPI] SPN not found in KDC database: %s", ticketSPN)
			continue
		}
		if c.debugKrb5 {
			expiry, _ := GetKrbTicketExpiry(krbClient, ticketSPN)
			logging.Infof("[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)", ticketSPN, ticket.Realm, ticket.EncPart.EType, ticket.EncPart.KVNO, FormatKrbExpiry(expiry))
		}
		if fromTicketCache && c.debugKrb5 {
			logging.Infof("[KRB5] Using cached service ticket for %s", ticketSPN)
		}
		gssapiClient := krb5.NewGSSAPIClient(krbClient, ticket, ekey, c.debugGSSAPI)
		if c.debugGSSAPI && !c.debugKrb5 {
			logging.Infof("[KRB5] Ticket details: realm=%s sname=%s etype=%d kvno=%d", ticket.Realm, ticket.SName.PrincipalNameString(), ticket.EncPart.EType, ticket.EncPart.KVNO)
		}
		lastErr = conn.GSSAPIBindRequestWithAPOptions(gssapiClient, &ldap.GSSAPIBindRequest{
			ServicePrincipalName: spn,
			AuthZID:              "",
		}, []int{flags.APOptionMutualRequired})
		if lastErr == nil {
			logging.Infof("Successfully authenticated to trusted LDAP with GSSAPI (%s)", spn)
			return nil
		}
		break
	}
	if lastErr != nil {
		return fmt.Errorf("GSSAPI bind failed: %v", lastErr)
	}

	return fmt.Errorf("GSSAPI bind failed: unknown error")
}

// extractHostFromURL extracts the hostname from an LDAP URL.
// Example: "ldap://dc.example.com:389" -> "dc.example.com"
func extractHostFromURL(serverURL string) string {
	// Remove protocol prefix
	url := strings.TrimPrefix(serverURL, "ldap://")
	url = strings.TrimPrefix(url, "ldaps://")

	// Split on colon to remove port
	parts := strings.Split(url, ":")
	return parts[0]
}

// initializeDNSResolver creates a new DNS resolver using the refactored pkg/dns package.
// This replaces the legacy global DNS functions with a proper interface-based resolver.
func initializeDNSResolver(config Config) dns.Resolver {
	// Create DNS cache
	srvCache := dns.NewMemoryCache(config.NegativeDNSCacheTTL)
	hostCache := dns.NewMemoryHostCache(config.NegativeDNSCacheTTL)

	// Create server tier manager
	tierManager := dns.NewServerTierManager(config.DNSFallbackWait)
	osServers := loadOSDNSServers()
	tierManager.SetOSServers(osServers)

	// Create resolver
	dnsConfig := &dns.Config{
		NegativeTTL:    config.NegativeDNSCacheTTL,
		FallbackWaitMs: int(config.DNSFallbackWait.Milliseconds()),
		DebugCache:     config.DebugDNSCache,
		DebugLookups:   config.DebugDNSLookups,
		PrimaryDomain:  config.DNSDomain,
	}

	resolver := dns.NewResolver(srvCache, hostCache, tierManager, dnsConfig)
	return resolver
}

// initializeKerberosAuthenticator creates a new Kerberos authenticator using the refactored pkg/krb5 package.
// This replaces the legacy bindGSSAPI function with a proper interface-based authenticator.
func initializeKerberosAuthenticator(config Config) krb5.Authenticator {
	service := krb5.DefaultService()
	service.Configure(krb5.ServiceOptions{
		DebugKrb5:                config.DebugKrb5,
		DebugGSSAPI:              config.DebugGSSAPI,
		DebugGSSAPISPNCandidates: config.DebugGSSAPISPNCandidates,
	})

	return service.NewAuthenticator()
}

// discoverDCWithResolver performs DC discovery using the refactored DNS resolver.
// This is a bridge function that adapts the new interface to the legacy function signature.
func discoverDCWithResolver(dnsDomain string, useTLS bool, resolver dns.Resolver) (string, error) {
	if resolver == nil {
		// Fallback to legacy discovery
		return discoverDC(dnsDomain, useTLS)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Determine service name based on TLS preference
	service := "_ldap._tcp." + dnsDomain
	if useTLS {
		service = "_ldaps._tcp." + dnsDomain
	}

	// Perform SRV lookup
	_, addrs, err := resolver.LookupSRV(ctx, service)
	if err != nil {
		// Fallback to legacy discovery on error
		return discoverDC(dnsDomain, useTLS)
	}

	if len(addrs) == 0 {
		return "", fmt.Errorf("no SRV records found for %s", service)
	}

	// Use the first DC
	dc := addrs[0].Target
	dc = strings.TrimSuffix(dc, ".")

	return dc, nil
}

// bindGSSAPIWithAuthenticator performs GSSAPI bind using the refactored Kerberos authenticator.
// This is a bridge function that adapts the new interface to the legacy LDAP connection.
func bindGSSAPIWithAuthenticator(conn *ldap.Conn, config Config, serverHost string, authenticator krb5.Authenticator, resolver dns.Resolver) error {
	if authenticator == nil {
		// Fallback to legacy bindGSSAPI
		return bindGSSAPI(conn, config, serverHost)
	}

	logging.Infof("[BIND-GSSAPI] Starting GSSAPI authentication for realm: %s", config.DNSDomain)

	// Set debug flags on authenticator
	authenticator.SetDebug(config.DebugKrb5, config.DebugGSSAPI, config.DebugGSSAPISPNCandidates)

	// Discover KDC if needed
	var kdcAddr string
	if config.DNSDomain != "" {
		kdc, err := discoverKDCWithResolver(config.DNSDomain, resolver)
		if err == nil {
			kdcAddr = kdc
			logging.Infof("Auto-discovered KDC: %s", kdcAddr)
		} else {
			logging.Infof("[KRB5] KDC discovery failed: %v, will use default", err)
		}
	}
	if config.KerberosKDCOverride != "" {
		kdcAddr = config.KerberosKDCOverride
		logging.Infof("Using Kerberos KDC override: %s", kdcAddr)
	} else if config.Server != "" && serverHost != "" {
		kdcAddr = fmt.Sprintf("%s:88", serverHost)
		logging.Infof("Using LDAP server as KDC: %s", kdcAddr)
	}

	// Attempt authentication - use config type from krb5 package
	authConfig := krb5.Config{
		Keytab:                   config.KerberosKeytab,
		Principal:                config.KerberosPrincipal,
		ServiceSPN:               config.KerberosServiceSPN,
		DNSDomain:                config.DNSDomain,
		DebugKrb5:                config.DebugKrb5,
		DebugGSSAPI:              config.DebugGSSAPI,
		DebugGSSAPISPNCandidates: config.DebugGSSAPISPNCandidates,
	}

	logging.Infof("Performing GSSAPI bind with principal %s", config.KerberosPrincipal)
	if err := authenticator.AuthenticateToServer(conn, authConfig, serverHost, kdcAddr); err != nil {
		return err
	}

	// AuthenticateToServer acquires the TGT and service tickets but doesn't perform
	// the actual GSSAPI SASL bind operation. Now call bindGSSAPI to complete the bind.
	// Since both functions use the same cache key format (principal|keytab), the cached
	// Kerberos client from AuthenticateToServer will be reused, avoiding redundant AS-REQs.
	return bindGSSAPI(conn, config, serverHost)
}

// discoverKDCWithResolver performs KDC discovery using the refactored DNS resolver.
func discoverKDCWithResolver(dnsDomain string, resolver dns.Resolver) (string, error) {
	if resolver == nil {
		// Fallback to legacy discovery
		return discoverKDC(dnsDomain)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Look up Kerberos KDC via SRV records
	service := "_kerberos._tcp." + dnsDomain
	_, addrs, err := resolver.LookupSRV(ctx, service)
	if err != nil {
		// Fallback to legacy discovery on error
		return discoverKDC(dnsDomain)
	}

	if len(addrs) == 0 {
		return "", fmt.Errorf("no Kerberos SRV records found for %s", service)
	}

	// Use the first KDC
	kdc := addrs[0]
	kdcAddr := strings.TrimSuffix(kdc.Target, ".")

	// Use port from SRV record, default to 88 if not specified
	port := uint16(88)
	if kdc.Port != 0 {
		port = kdc.Port
	}

	return fmt.Sprintf("%s:%d", kdcAddr, port), nil
}
