package dns

import (
	"net"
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
	addrs, err := lookupHostWithFallback(hostname, preferred, fallback)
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
	names, err := lookupAddrWithFallback(ipAddr, preferred, fallback)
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
	nameLower := normalizeDomainKey(name)
	matchDomain := bestMatchDomain(nameLower, GetAllDomainDNSServers())
	if matchDomain == "" {
		matchDomain = GetDefaultLookupDomain()
	}
	if servers := getDNSServersForLookupDomain(matchDomain); len(servers) > 0 {
		return servers, nil
	}
	return DefaultDNSServers(), nil
}

// GetDNSLookupPlanForAddr returns preferred/fallback DNS servers for a reverse lookup.
// This selects servers based on the primary DNS domain configured for reverse lookups.
// Note: Site-specific routing is handled at the dcrouter level.
func GetDNSLookupPlanForAddr() (preferred []string, fallback []string) {
	domain := GetPrimaryDNSDomain()
	if servers := getDNSServersForLookupDomain(domain); len(servers) > 0 {
		return servers, nil
	}
	if fallbackDomain := GetDefaultLookupDomain(); fallbackDomain != "" {
		if servers := getDNSServersForLookupDomain(fallbackDomain); len(servers) > 0 {
			return servers, nil
		}
	}
	return DefaultDNSServers(), nil
}

// GetDNSServersForName returns the best DNS server list for a given name.
// It looks up domain-specific servers and falls back to system DNS servers.
func GetDNSServersForName(name string) []string {
	preferred, _ := GetDNSLookupPlanForName(name)
	if len(preferred) > 0 {
		return preferred
	}
	return DefaultDNSServers()
}

// GetDNSServersForAddr returns the best DNS server list for a reverse lookup.
// It looks up servers for the primary DNS domain or falls back to system DNS.
func GetDNSServersForAddr() []string {
	preferred, _ := GetDNSLookupPlanForAddr()
	if len(preferred) > 0 {
		return preferred
	}
	return DefaultDNSServers()
}

// UpdateDomainDNSServersFromSRV discovers DNS servers from domain SRV records.
// It queries hostnames from SRV records and extracts their IPs as DNS servers for the domain.
func UpdateDomainDNSServersFromSRV(dnsDomain string, addrs []*net.SRV) {
	// Deprecated: DNS server tracking is managed by DCRouter.
	// This function is retained as a compatibility no-op.
	_, _ = dnsDomain, addrs
}

func getDNSServersForLookupDomain(domain string) []string {
	normalizedDomain := normalizeDomainKey(domain)
	if normalizedDomain == "" {
		return nil
	}

	primaryDomain := normalizeDomainKey(GetPrimaryDNSDomain())
	if primaryDomain == "" || normalizedDomain == primaryDomain {
		return uniqueServers(GetDomainDNSServers(normalizedDomain))
	}

	primaryServers := GetDomainDNSServers(primaryDomain)
	trustedServers := GetDomainDNSServers(normalizedDomain)
	combined := append([]string{}, primaryServers...)
	combined = append(combined, trustedServers...)
	return uniqueServers(combined)
}

func uniqueServers(servers []string) []string {
	if len(servers) == 0 {
		return nil
	}
	result := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, server := range servers {
		if server == "" {
			continue
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		result = append(result, server)
	}
	return result
}

func bestMatchDomain(name string, domainServersMap map[string][]string) string {
	best := ""
	for domain := range domainServersMap {
		if isDomainMatch(name, domain) && len(domain) > len(best) {
			best = domain
		}
	}
	return best
}
