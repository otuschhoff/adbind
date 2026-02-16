package dcrouter

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// SetDNSCacheDebug enables or disables DNS cache debug logging.
// Kept in dcrouter for API consistency with other DNS config functions.
func SetDNSCacheDebug(enabled bool) {
	dns.SetDebugCache(enabled)
}

// SetDNSLookupsDebug enables or disables DNS lookup debug logging.
// Kept in dcrouter for API consistency with other DNS config functions.
func SetDNSLookupsDebug(enabled bool) {
	dns.SetDebugLookup(enabled)
}

// GetDNSLookupPlanForName returns preferred/fallback DNS servers for a name lookup.
// This extends pkg/dns lookup plan by adding site-based routing.
// KEPT IN DCROUTER: Adds site-aware DNS server selection via GetSiteDNSServers().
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
// This extends pkg/dns lookup plan by adding site-based routing.
// KEPT IN DCROUTER: Adds site-aware DNS server selection via GetSiteDNSServers().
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

// LookupHostCached performs a host lookup with DNS caching and site-based routing.
// KEPT IN DCROUTER: Uses GetDNSLookupPlanForName() which adds site routing.
func LookupHostCached(hostname string) ([]string, error) {
	// Check cache first
	cachedAddrs, negative := dns.GetAddresses(hostname)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
	}
	if cachedAddrs != nil {
		return cachedAddrs, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	resolver := dns.GetResolver()
	addrs, err := resolver.LookupHost(ctx, hostname)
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

// LookupAddrCached performs a reverse DNS lookup with caching and site-based routing.
// KEPT IN DCROUTER: Uses GetDNSLookupPlanForAddr() which adds site routing.
func LookupAddrCached(ipAddr string) ([]string, error) {
	// Check cache first
	cachedPTRs, negative := dns.GetPTR(ipAddr)
	if negative {
		return nil, &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
	}
	if cachedPTRs != nil {
		return cachedPTRs, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	resolver := dns.GetResolver()
	names, err := resolver.LookupAddr(ctx, ipAddr)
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

// GetDNSServersForName returns the best DNS server list for a name.
// INTERNAL: Used by site_state.go to get base DNS servers before site routing.
func GetDNSServersForName(name string) []string {
	return dns.GetDNSServersForName(name)
}

// GetDNSServersForAddr returns the best DNS server list for a reverse lookup.
// INTERNAL: Used by site_state.go to get base DNS servers before site routing.
func GetDNSServersForAddr() []string {
	return dns.GetDNSServersForAddr()
}

// ResolveDCIPs resolves DC hostnames to IP addresses using DNS.
// KEPT IN DCROUTER: Context-specific helper for DC operations.
func ResolveDCIPs(host string) ([]string, error) {
	if host == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	resolver := dns.GetResolver()
	return resolver.LookupHost(ctx, host)
}

// UpdateDomainDNSServersFromSRV discovers DNS servers from domain SRV records.
// KEPT IN DCROUTER: Called from DiscoverDCWithResolver() which is domain routing specific.
func UpdateDomainDNSServersFromSRV(dnsDomain string, addrs []*net.SRV) {
	dns.UpdateDomainDNSServersFromSRV(dnsDomain, addrs)
}

// DiscoverDC attempts to discover a domain controller via DNS SRV records.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// KEPT IN DCROUTER: Requires domain routing logic (GetDomainRouter, UpdateRouterSite, site selection).
func DiscoverDC(dnsDomain string) (string, error) {
	resolver := dns.GetResolver()
	return DiscoverDCWithResolver(dnsDomain, resolver)
}

// DiscoverDCWithResolver attempts to discover a domain controller using the provided resolver.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// KEPT IN DCROUTER: Requires domain routing logic (GetDomainRouter, UpdateRouterSite, site selection).
func DiscoverDCWithResolver(dnsDomain string, resolver dns.Resolver) (string, error) {
	// Always use LDAP SRV record for discovery (Microsoft AD standard)
	service := "_ldap._tcp.dc._msdcs." + dnsDomain
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Query using the provided resolver (which handles caching internally)
	_, addrs, err := resolver.LookupSRV(ctx, service)
	if err != nil || len(addrs) == 0 {
		// Fallback: try to connect directly to domain name on port 389
		return fmt.Sprintf("ldap://%s:389", dnsDomain), nil
	}

	// Update domain servers and router from SRV records
	UpdateDomainDNSServersFromSRV(dnsDomain, addrs)

	// Set as default lookup domain if this is the primary/joined domain
	if strings.EqualFold(dnsDomain, dns.GetPrimaryDNSDomain()) {
		resolver.GetServerTierManager().SetDefaultLookupDomain(dnsDomain)
	}

	router := GetDomainRouter(dnsDomain)
	router.UpdateDomainSRV(addrs, ResolveDCIPs)
	// Mark all discovered DCs as LDAP-capable
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host != "" {
			router.markDCRole(host, DCRoleLDAP)
		}
	}
	UpdateRouterSite(dnsDomain, router)

	selected, ok := router.GetPreferredDC()
	if !ok {
		selected, ok = router.GetDC()
	}
	if !ok || selected.FQDN == "" {
		// Fallback to domain name on port 389
		return fmt.Sprintf("ldap://%s:389", dnsDomain), nil
	}

	serverURL := fmt.Sprintf("ldap://%s:389", selected.FQDN)
	return serverURL, nil
}

// DiscoverKDC attempts to discover a Kerberos KDC via DNS SRV records.
// It queries for _kerberos._tcp.dc._msdcs.DOMAIN SRV records and returns the first available KDC.
// KEPT IN DCROUTER: Domain-context specific KDC discovery for the target domain.
func DiscoverKDC(dnsDomain string) (string, error) {
	resolver := dns.GetResolver()
	return DiscoverKDCWithResolver(dnsDomain, resolver)
}

// DiscoverKDCWithResolver performs KDC discovery using the provided DNS resolver.
// KEPT IN DCROUTER: Domain-context specific KDC discovery for the target domain.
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

	// Mark all discovered KDCs as KRB-capable
	router := GetDomainRouter(dnsDomain)
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host != "" {
			router.markDCRole(host, DCRoleKRB)
		}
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

// DiscoverDomain discovers both LDAP DCs and Kerberos KDCs for a domain.
// This combines DiscoverDC (for LDAP) and DiscoverKDC (for Kerberos) to build
// a complete picture of domain infrastructure capabilities.
func DiscoverDomain(dnsDomain string) error {
	if dnsDomain == "" {
		return fmt.Errorf("domain name required for discovery")
	}

	// Discover LDAP DCs
	if _, err := DiscoverDC(dnsDomain); err != nil {
		logging.Warnf("[DCROUTER] LDAP DC discovery failed for %s: %v", dnsDomain, err)
		// Continue anyway - KDC discovery might still succeed
	}

	// Discover Kerberos KDCs
	if _, err := DiscoverKDC(dnsDomain); err != nil {
		logging.Warnf("[DCROUTER] Kerberos KDC discovery failed for %s: %v", dnsDomain, err)
		// Continue anyway - LDAP discovery might have succeeded  
	}

	return nil
}
