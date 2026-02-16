package dcrouter

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
)

// SetDNSCacheDebug enables or disables DNS cache debug logging.
func SetDNSCacheDebug(enabled bool) {
	dns.SetDebugCache(enabled)
}

// SetDNSLookupsDebug enables or disables DNS lookup debug logging.
func SetDNSLookupsDebug(enabled bool) {
	dns.SetDebugLookup(enabled)
}

// SetDNSCacheNegativeTTL sets the TTL for negative DNS cache entries.
// If ttl is <= 0, it defaults to 1 hour.
func SetDNSCacheNegativeTTL(ttl time.Duration) {
	dns.SetNegativeTTL(ttl)
}

// SetDNSFallbackWait sets how long to wait before racing to all DC DNS servers.
// If wait is <= 0, it defaults to 20ms.
func SetDNSFallbackWait(wait time.Duration) {
	dns.SetFallbackWait(wait)
}

// GetDNSLookupPlanForName returns preferred/fallback DNS servers for a name.
func GetDNSLookupPlanForName(name string) (preferred []string, fallback []string) {
	lower := strings.ToLower(name)
	domainServersMap := dns.GetAllDomainDNSServers()
	bestMatch := ""
	for domain := range domainServersMap {
		if strings.HasSuffix(lower, domain) {
			if len(domain) > len(bestMatch) {
				bestMatch = domain
			}
		}
	}
	var domainServers []string
	if bestMatch != "" {
		domainServers = dns.GetDomainDNSServers(bestMatch)
	}

	siteServers := GetSiteDNSServers(bestMatch)
	if len(siteServers) > 0 {
		preferred = siteServers
		fallback = RemoveServers(domainServers, siteServers)
		return preferred, fallback
	}
	if len(domainServers) > 0 {
		return domainServers, nil
	}
	return dns.DefaultDNSServers(), nil
}

// GetDNSLookupPlanForAddr returns preferred/fallback DNS servers for a reverse lookup.
func GetDNSLookupPlanForAddr() (preferred []string, fallback []string) {
	domain := dns.GetPrimaryDNSDomain()
	var domainServers []string
	if domain != "" {
		domainServers = dns.GetDomainDNSServers(domain)
	}

	siteServers := GetSiteDNSServers(domain)
	if len(siteServers) > 0 {
		preferred = siteServers
		fallback = RemoveServers(domainServers, siteServers)
		return preferred, fallback
	}
	if len(domainServers) > 0 {
		return domainServers, nil
	}
	return dns.DefaultDNSServers(), nil
}

// GetDNSServersForName returns the best DNS server list for a name.
func GetDNSServersForName(name string) []string {
	lower := strings.ToLower(name)
	domainServersMap := dns.GetAllDomainDNSServers()

	bestMatch := ""
	for domain := range domainServersMap {
		if strings.HasSuffix(lower, domain) {
			if len(domain) > len(bestMatch) {
				bestMatch = domain
			}
		}
	}
	if bestMatch != "" {
		servers := dns.GetDomainDNSServers(bestMatch)
		if len(servers) > 0 {
			return servers
		}
	}
	return dns.DefaultDNSServers()
}

// GetDNSServersForAddr returns the best DNS server list for a reverse lookup.
func GetDNSServersForAddr() []string {
	domain := dns.GetPrimaryDNSDomain()
	if domain != "" {
		if servers := dns.GetDomainDNSServers(domain); len(servers) > 0 {
			return servers
		}
	}
	return dns.DefaultDNSServers()
}

// ResolveDCIPs resolves DC IPs using the current DNS servers.
func ResolveDCIPs(host string) ([]string, error) {
	if host == "" {
		return nil, nil
	}
	return dns.LookupHostWithServers(host, dns.DefaultDNSServers())
}

// UpdateDomainDNSServersFromSRV discovers DNS servers from domain SRV records.
func UpdateDomainDNSServersFromSRV(dnsDomain string, addrs []*net.SRV) {
	if dnsDomain == "" || len(addrs) == 0 {
		return
	}
	defaultServers := dns.DefaultDNSServers()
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
		ips, err := dns.LookupHostWithServers(host, defaultServers)
		if err != nil {
			continue
		}
		servers = append(servers, ips...)
	}
	dns.SetDomainDNSServers(dnsDomain, servers)
}

// LookupHostCached performs a host lookup with DNS caching.
// Caches A/AAAA record lookups with a default 24-hour TTL.
func LookupHostCached(hostname string) ([]string, error) {
	// Check cache first
	cachedAddrs, negative := dns.GetAddresses(hostname)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
	}
	if cachedAddrs != nil {
		return cachedAddrs, nil
	}

	// Perform actual lookup
	preferred, fallback := GetDNSLookupPlanForName(hostname)
	addrs, err := dns.LookupHostWithFallback(hostname, preferred, fallback)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
		}
		dns.SetNegative("A", hostname)
		return nil, err
	}

	// Cache with default TTL of 86400 seconds (1 day)
	dns.Set("A", hostname, nil, addrs, nil, 86400*time.Second, false)

	return addrs, nil
}

// LookupAddrCached performs a reverse DNS lookup with caching.
// Caches PTR record lookups with a default 24-hour TTL.
func LookupAddrCached(ipAddr string) ([]string, error) {
	// Check cache first
	cachedPTRs, negative := dns.GetPTR(ipAddr)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
	}
	if cachedPTRs != nil {
		return cachedPTRs, nil
	}

	// Perform actual lookup
	preferred, fallback := GetDNSLookupPlanForAddr()
	names, err := dns.LookupAddrWithFallback(ipAddr, preferred, fallback)
	if err != nil || len(names) == 0 {
		if err == nil {
			err = &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
		}
		dns.SetNegative("PTR", ipAddr)
		return nil, err
	}

	// Cache with default TTL of 86400 seconds (1 day)
	dns.Set("PTR", ipAddr, nil, nil, names, 86400*time.Second, false)

	return names, nil
}

// DiscoverDC attempts to discover a domain controller via DNS SRV records.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// Uses the singleton DNS resolver configured during application startup.
func DiscoverDC(dnsDomain string, useTLS bool) (string, error) {
	resolver := dns.GetResolver()
	return DiscoverDCWithResolver(dnsDomain, useTLS, resolver)
}

// DiscoverDCWithResolver attempts to discover a domain controller using the provided resolver.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// Results are cached with TTL support - cache is refreshed if half the TTL has passed.
func DiscoverDCWithResolver(dnsDomain string, useTLS bool, resolver dns.Resolver) (string, error) {
	// Always use LDAP SRV record for discovery (Microsoft AD standard)
	service := "_ldap._tcp.dc._msdcs." + dnsDomain
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Query using the provided resolver (which handles caching internally)
	_, addrs, err := resolver.LookupSRV(ctx, service)
	if err != nil || len(addrs) == 0 {
		// Fallback: try to connect directly to domain name
		port := "389"
		if useTLS {
			port = "636"
		}
		return fmt.Sprintf("ldap://%s:%s", dnsDomain, port), nil
	}

	// Update domain servers and router from SRV records
	UpdateDomainDNSServersFromSRV(dnsDomain, addrs)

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
// Uses the singleton DNS resolver configured during application startup.
func DiscoverKDC(dnsDomain string) (string, error) {
	resolver := dns.GetResolver()
	return DiscoverKDCWithResolver(dnsDomain, resolver)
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
