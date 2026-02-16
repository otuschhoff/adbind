package dcrouter

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dnscache"
	"github.com/otuschhoff/adbind/pkg/dns"
)

var (
	dnsServerMu       sync.RWMutex
	defaultDNSServers []string
	domainDNSServers  = make(map[string][]string)
	primaryDNSDomain  string
)

func init() {
	defaultDNSServers = LoadOSDNSServers()
}

// LoadOSDNSServers reads OS resolver configuration and returns nameserver IPs.
func LoadOSDNSServers() []string {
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

// DefaultDNSServers returns the configured OS DNS servers.
func DefaultDNSServers() []string {
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	servers := make([]string, 0, len(defaultDNSServers))
	servers = append(servers, defaultDNSServers...)
	return servers
}

// SetDNSCacheDebug enables or disables DNS cache debug logging.
func SetDNSCacheDebug(enabled bool) {
	dnscache.SetDebugCache(enabled)
}

// SetDNSLookupsDebug enables or disables DNS lookup debug logging.
func SetDNSLookupsDebug(enabled bool) {
	dnscache.SetDebugLookup(enabled)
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
	dnscache.SetNegativeTTL(ttl)
}

// SetDNSFallbackWait sets how long to wait before racing to all DC DNS servers.
// If wait is <= 0, it defaults to 20ms.
func SetDNSFallbackWait(wait time.Duration) {
	dnscache.SetFallbackWait(wait)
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
}

// GetDNSLookupPlanForName returns preferred/fallback DNS servers for a name.
func GetDNSLookupPlanForName(name string) (preferred []string, fallback []string) {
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
	if bestMatch != "" {
		domainServers = domainDNSServers[bestMatch]
	}
	dnsServerMu.RUnlock()

	siteServers := GetSiteDNSServers(bestMatch)
	if len(siteServers) > 0 {
		preferred = siteServers
		fallback = RemoveServers(domainServers, siteServers)
		return preferred, fallback
	}
	if len(domainServers) > 0 {
		return domainServers, nil
	}
	return DefaultDNSServers(), nil
}

// GetDNSLookupPlanForAddr returns preferred/fallback DNS servers for a reverse lookup.
func GetDNSLookupPlanForAddr() (preferred []string, fallback []string) {
	dnsServerMu.RLock()
	domain := primaryDNSDomain
	var domainServers []string
	if domain != "" {
		domainServers = domainDNSServers[domain]
	}
	dnsServerMu.RUnlock()

	siteServers := GetSiteDNSServers(domain)
	if len(siteServers) > 0 {
		preferred = siteServers
		fallback = RemoveServers(domainServers, siteServers)
		return preferred, fallback
	}
	if len(domainServers) > 0 {
		return domainServers, nil
	}
	return DefaultDNSServers(), nil
}

// GetDNSServersForName returns the best DNS server list for a name.
func GetDNSServersForName(name string) []string {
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
		return servers
	}
	return DefaultDNSServers()
}

// GetDNSServersForAddr returns the best DNS server list for a reverse lookup.
func GetDNSServersForAddr() []string {
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	if primaryDNSDomain != "" {
		if servers, ok := domainDNSServers[primaryDNSDomain]; ok {
			return servers
		}
	}
	return DefaultDNSServers()
}

// ResolveDCIPs resolves DC IPs using the current DNS servers.
func ResolveDCIPs(host string) ([]string, error) {
	if host == "" {
		return nil, nil
	}
	return dnscache.LookupHostWithServers(host, DefaultDNSServers())
}

// UpdateDomainDNSServersFromSRV discovers DNS servers from domain SRV records.
func UpdateDomainDNSServersFromSRV(dnsDomain string, addrs []*net.SRV) {
	if dnsDomain == "" || len(addrs) == 0 {
		return
	}
	defaultServers := DefaultDNSServers()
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
		ips, err := dnscache.LookupHostWithServers(host, defaultServers)
		if err != nil {
			continue
		}
		servers = append(servers, ips...)
	}
	setDomainDNSServers(dnsDomain, servers)
}

// LookupHostCached performs a host lookup with DNS caching.
// Caches A/AAAA record lookups with a default 24-hour TTL.
func LookupHostCached(hostname string) ([]string, error) {
	// Check cache first
	cachedAddrs, negative := dnscache.GetAddresses(hostname)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
	}
	if cachedAddrs != nil {
		return cachedAddrs, nil
	}

	// Perform actual lookup
	preferred, fallback := GetDNSLookupPlanForName(hostname)
	addrs, err := dnscache.LookupHostWithFallback(hostname, preferred, fallback)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
		}
		dnscache.SetNegative("A", hostname)
		return nil, err
	}

	// Cache with default TTL of 86400 seconds (1 day)
	dnscache.Set("A", hostname, nil, addrs, nil, 86400*time.Second, false)

	return addrs, nil
}

// LookupAddrCached performs a reverse DNS lookup with caching.
// Caches PTR record lookups with a default 24-hour TTL.
func LookupAddrCached(ipAddr string) ([]string, error) {
	// Check cache first
	cachedPTRs, negative := dnscache.GetPTR(ipAddr)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
	}
	if cachedPTRs != nil {
		return cachedPTRs, nil
	}

	// Perform actual lookup
	preferred, fallback := GetDNSLookupPlanForAddr()
	names, err := dnscache.LookupAddrWithFallback(ipAddr, preferred, fallback)
	if err != nil || len(names) == 0 {
		if err == nil {
			err = &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
		}
		dnscache.SetNegative("PTR", ipAddr)
		return nil, err
	}

	// Cache with default TTL of 86400 seconds (1 day)
	dnscache.Set("PTR", ipAddr, nil, nil, names, 86400*time.Second, false)

	return names, nil
}

// DiscoverDC attempts to discover a domain controller via DNS SRV records.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// Results are cached with TTL support - cache is refreshed if half the TTL has passed.
func DiscoverDC(dnsDomain string, useTLS bool) (string, error) {
	// Always use LDAP SRV record for discovery (Microsoft AD standard)
	service := "_ldap._tcp.dc._msdcs." + dnsDomain

	// Check cache first
	cachedRecords, negative := dnscache.GetSRV("SRV", service)
	var addrs []*net.SRV
	var err error

	if negative {
		port := "389"
		if useTLS {
			port = "636"
		}
		return fmt.Sprintf("ldap://%s:%s", dnsDomain, port), nil
	}

	if cachedRecords != nil {
		addrs = cachedRecords
	} else {
		preferred, fallback := GetDNSLookupPlanForName(service)
		_, addrs, err = dnscache.LookupSRVWithFallback(service, preferred, fallback)
		if err != nil || len(addrs) == 0 {
			// Fallback: try to connect directly to domain name
			dnscache.SetNegative("SRV", service)
			port := "389"
			if useTLS {
				port = "636"
			}
			return fmt.Sprintf("ldap://%s:%s", dnsDomain, port), nil
		}
		// Cache with default TTL of 86400 seconds (1 day) - typical DNS TTL
		dnscache.Set("SRV", service, addrs, nil, nil, 86400*time.Second, false)
		UpdateDomainDNSServersFromSRV(dnsDomain, addrs)
	}

	router := GetDomainRouter(dnsDomain)
	router.UpdateDomainSRV(addrs, ResolveDCIPs)
	UpdateRouterSite(dnsDomain, router)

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

// DiscoverKDC attempts to discover a Kerberos KDC via DNS SRV records.
// It queries for _kerberos._tcp.dc._msdcs.DOMAIN SRV records and returns the first available KDC.
// Results are cached with TTL support - cache is refreshed if half the TTL has passed.
func DiscoverKDC(dnsDomain string) (string, error) {
	service := "_kerberos._tcp.dc._msdcs." + dnsDomain

	// Check cache first
	cachedRecords, negative := dnscache.GetSRV("SRV", service)
	var addrs []*net.SRV
	var err error

	if negative {
		return "", fmt.Errorf("DNS SRV lookup failed for %s: cached negative response", service)
	}

	if cachedRecords != nil {
		addrs = cachedRecords
	} else {
		preferred, fallback := GetDNSLookupPlanForName(service)
		_, addrs, err = dnscache.LookupSRVWithFallback(service, preferred, fallback)
		if err != nil || len(addrs) == 0 {
			dnscache.SetNegative("SRV", service)
			return "", fmt.Errorf("DNS SRV lookup failed for %s: %v", service, err)
		}
		// Cache with default TTL of 86400 seconds (1 day) - typical DNS TTL
		dnscache.Set("SRV", service, addrs, nil, nil, 86400*time.Second, false)
		UpdateDomainDNSServersFromSRV(dnsDomain, addrs)
	}

	router := GetDomainRouter(dnsDomain)
	router.UpdateDomainSRV(addrs, ResolveDCIPs)
	UpdateRouterSite(dnsDomain, router)

	selected, ok := router.GetPreferredDC()
	if !ok {
		selected, ok = router.GetDC()
	}
	if !ok || selected.FQDN == "" {
		return "", fmt.Errorf("no KDC candidates available for %s", dnsDomain)
	}

	return fmt.Sprintf("%s:%d", selected.FQDN, 88), nil
}

// DiscoverDCWithResolver performs DC discovery using the refactored DNS resolver.
// This is a bridge function that adapts the new interface to the legacy function signature.
func DiscoverDCWithResolver(dnsDomain string, useTLS bool, resolver dns.Resolver) (string, error) {
	if resolver == nil {
		// Fallback to legacy discovery
		return DiscoverDC(dnsDomain, useTLS)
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
		return DiscoverDC(dnsDomain, useTLS)
	}

	if len(addrs) == 0 {
		return "", fmt.Errorf("no SRV records found for %s", service)
	}

	// Use the first DC
	dc := addrs[0].Target
	dc = strings.TrimSuffix(dc, ".")

	return dc, nil
}

// DiscoverKDCWithResolver performs KDC discovery using the refactored DNS resolver.
func DiscoverKDCWithResolver(dnsDomain string, resolver dns.Resolver) (string, error) {
	if resolver == nil {
		// Fallback to legacy discovery
		return DiscoverKDC(dnsDomain)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Look up Kerberos KDC via SRV records
	service := "_kerberos._tcp." + dnsDomain
	_, addrs, err := resolver.LookupSRV(ctx, service)
	if err != nil {
		// Fallback to legacy discovery on error
		return DiscoverKDC(dnsDomain)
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
