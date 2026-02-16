package dns

import (
	"net"
	"strings"
	"time"
)

// LookupHostCached performs a host lookup with DNS caching.
// Caches A/AAAA record lookups with a default 24-hour TTL.
func LookupHostCached(hostname string) ([]string, error) {
	// Check cache first
	cachedAddrs, negative := GetAddresses(hostname)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
	}
	if cachedAddrs != nil {
		return cachedAddrs, nil
	}

	// Perform actual lookup using domain-specific servers
	preferred, fallback := GetDNSLookupPlanForName(hostname)
	addrs, err := LookupHostWithFallback(hostname, preferred, fallback)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
		}
		SetNegative("A", hostname)
		return nil, err
	}

	// Cache with default TTL of 86400 seconds (1 day)
	Set("A", hostname, nil, addrs, nil, 86400*time.Second, false)

	return addrs, nil
}

// LookupAddrCached performs a reverse DNS lookup with caching.
// Caches PTR record lookups with a default 24-hour TTL.
func LookupAddrCached(ipAddr string) ([]string, error) {
	// Check cache first
	cachedPTRs, negative := GetPTR(ipAddr)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
	}
	if cachedPTRs != nil {
		return cachedPTRs, nil
	}

	// Perform actual lookup using domain-specific servers
	preferred, fallback := GetDNSLookupPlanForAddr()
	names, err := LookupAddrWithFallback(ipAddr, preferred, fallback)
	if err != nil || len(names) == 0 {
		if err == nil {
			err = &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
		}
		SetNegative("PTR", ipAddr)
		return nil, err
	}

	// Cache with default TTL of 86400 seconds (1 day)
	Set("PTR", ipAddr, nil, nil, names, 86400*time.Second, false)

	return names, nil
}

// GetDNSLookupPlanForName returns preferred/fallback DNS servers for a name lookup.
// This selects servers based on configured domain-specific servers, falling back to system DNS.
// Note: Site-specific routing is handled at the dcrouter level.
func GetDNSLookupPlanForName(name string) (preferred []string, fallback []string) {
	lower := strings.ToLower(name)
	domainServersMap := GetAllDomainDNSServers()
	bestMatch := ""
	
	// Find the longest matching domain suffix
	for domain := range domainServersMap {
		if strings.HasSuffix(lower, domain) {
			if len(domain) > len(bestMatch) {
				bestMatch = domain
			}
		}
	}
	
	var domainServers []string
	if bestMatch != "" {
		domainServers = GetDomainDNSServers(bestMatch)
	}
	
	// Return domain-specific servers if available, otherwise system servers
	if len(domainServers) > 0 {
		return domainServers, nil
	}
	return DefaultDNSServers(), nil
}

// GetDNSLookupPlanForAddr returns preferred/fallback DNS servers for a reverse lookup.
// This selects servers based on the primary DNS domain configured for reverse lookups.
// Note: Site-specific routing is handled at the dcrouter level.
func GetDNSLookupPlanForAddr() (preferred []string, fallback []string) {
	domain := GetPrimaryDNSDomain()
	if domain != "" {
		if servers := GetDomainDNSServers(domain); len(servers) > 0 {
			return servers, nil
		}
	}
	return DefaultDNSServers(), nil
}

// GetDNSServersForName returns the best DNS server list for a given name.
// It looks up domain-specific servers and falls back to system DNS servers.
func GetDNSServersForName(name string) []string {
	lower := strings.ToLower(name)
	domainServersMap := GetAllDomainDNSServers()

	bestMatch := ""
	for domain := range domainServersMap {
		if strings.HasSuffix(lower, domain) {
			if len(domain) > len(bestMatch) {
				bestMatch = domain
			}
		}
	}
	if bestMatch != "" {
		if servers := GetDomainDNSServers(bestMatch); len(servers) > 0 {
			return servers
		}
	}
	return DefaultDNSServers()
}

// GetDNSServersForAddr returns the best DNS server list for a reverse lookup.
// It looks up servers for the primary DNS domain or falls back to system DNS.
func GetDNSServersForAddr() []string {
	domain := GetPrimaryDNSDomain()
	if domain != "" {
		if servers := GetDomainDNSServers(domain); len(servers) > 0 {
			return servers
		}
	}
	return DefaultDNSServers()
}

// UpdateDomainDNSServersFromSRV discovers DNS servers from domain SRV records.
// It queries hostnames from SRV records and extracts their IPs as DNS servers for the domain.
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
		ips, err := LookupHostWithServers(host, defaultServers)
		if err != nil {
			continue
		}
		servers = append(servers, ips...)
	}
	SetDomainDNSServers(dnsDomain, servers)
}
