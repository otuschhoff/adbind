package dns

import (
	"context"
	"fmt"
	"net"
)

// LookupHostCached performs a host lookup with DNS caching.
// A/AAAA answers retain their wire TTLs through the shared resolver.
func LookupHostCached(hostname string) ([]string, error) {
	return LookupHostCachedContext(context.Background(), hostname)
}

// LookupHostCachedContext retains compatibility resolver/cache policy while
// allowing callers to bound and cancel the entire operation.
func LookupHostCachedContext(parent context.Context, hostname string) ([]string, error) {
	ctx, cancel := context.WithTimeout(parent, LookupTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("before cached host lookup: %w", err)
	}
	addrs, err := compatibilityResolver().LookupHost(ctx, hostname)
	if err != nil {
		return addrs, fmt.Errorf("look up cached host: %w", err)
	}
	return addrs, nil
}

// LookupAddrCached performs a reverse DNS lookup with caching.
// PTR answers retain their wire TTLs through the shared resolver.
func LookupAddrCached(ipAddr string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	names, err := compatibilityResolver().LookupAddr(ctx, ipAddr)
	if err != nil {
		return names, fmt.Errorf("look up cached reverse address: %w", err)
	}
	return names, nil
}

func compatibilityResolver() *resolver {
	if current := initializedResolver(); current != nil {
		return current
	}
	tiers := NewServerTierManager(0)
	tiers.SetOSServers(DefaultDNSServers())
	for domain, servers := range GetAllDomainDNSServers() {
		tiers.SetDomainServers(domain, servers)
	}
	tiers.SetDefaultLookupDomain(GetDefaultLookupDomain())
	ttl := legacyCache.negativeTTL
	return newResolver(NewMemoryCache(ttl), NewMemoryHostCache(ttl), tiers, &Config{NegativeTTL: ttl})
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
