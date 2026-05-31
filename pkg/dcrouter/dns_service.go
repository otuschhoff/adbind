package dcrouter

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/stats"
	"golang.org/x/sync/singleflight"
)

var roleCheckSingleflight singleflight.Group

func markRoleAfterTCPCheck(router *Router, host string, port uint16, role DCRole, dialFn func(string, uint16) bool) {
	if router == nil || host == "" || dialFn == nil {
		return
	}

	key := fmt.Sprintf("rolecheck|tcp|%s|%s|%d", strings.ToLower(host), roleName(role), port)
	result, _, shared := roleCheckSingleflight.Do(key, func() (interface{}, error) {
		return dialFn(host, port), nil
	})

	reachable, _ := result.(bool)
	if router.debug && shared {
		logging.Debugf("%s Reused in-flight %s role check for %s:%d", router.logPrefix(), roleName(role), host, port)
	}

	if reachable {
		router.markDCRole(host, role)
	} else {
		logging.Debugf("%s Skipping %s role mark for %s:%d (TCP handshake failed)", router.logPrefix(), roleName(role), host, port)
	}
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

// GetDC is a convenience function that discovers a domain controller via DNS SRV records.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// This is equivalent to DiscoverDC and is the recommended API for new code.
func GetDC(dnsDomain string) (string, error) {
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
	dnsStart := time.Now()
	_, addrs, err := resolver.LookupSRV(ctx, service)
	stats.ObserveDCDNSQuery(dnsDomain, service, "dcrouter.DiscoverDCWithResolver", time.Since(dnsStart), err)
	if err != nil || len(addrs) == 0 {
		// Fallback: try to connect directly to domain name on port 389
		return fmt.Sprintf("ldap://%s:389", dnsDomain), nil
	}
	addrs = uniqueSRVRecords(addrs)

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
		if host == "" {
			continue
		}

		port := uint16(389)
		if addr.Port != 0 {
			port = addr.Port
		}

		markRoleAfterTCPCheck(router, host, port, DCRoleLDAP, canDialLDAPTCP)
	}
	UpdateRouterSite(dnsDomain, router)

	selected, ok := router.GetLocalSiteDc()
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
	dnsDomain = strings.TrimSuffix(strings.TrimSpace(dnsDomain), ".")
	if dnsDomain == "" {
		return "", fmt.Errorf("domain name required for KDC discovery")
	}

	fallbackKDC := fmt.Sprintf("%s:88", dnsDomain)

	if resolver == nil {
		// Non-recursive fallback when resolver is unavailable
		return fallbackKDC, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Look up Kerberos KDC via AD DC-scoped SRV records
	service := "_kerberos._tcp.dc._msdcs." + dnsDomain
	dnsStart := time.Now()
	_, addrs, err := resolver.LookupSRV(ctx, service)
	stats.ObserveDCDNSQuery(dnsDomain, service, "dcrouter.DiscoverKDCWithResolver", time.Since(dnsStart), err)
	if err != nil {
		// Non-recursive fallback on lookup error
		return fallbackKDC, nil
	}
	addrs = uniqueSRVRecords(addrs)

	if len(addrs) == 0 {
		return "", fmt.Errorf("no Kerberos SRV records found for %s", service)
	}

	// Mark all discovered KDCs as KRB-capable
	router := GetDomainRouter(dnsDomain)
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}

		port := uint16(88)
		if addr.Port != 0 {
			port = addr.Port
		}

		markRoleAfterTCPCheck(router, host, port, DCRoleKRB, canDialKerberosTCP)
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

func canDialKerberosTCP(host string, port uint16) bool {
	return canDialTCP(host, port, 2*time.Second)
}

func canDialLDAPTCP(host string, port uint16) bool {
	return canDialTCP(host, port, 2*time.Second)
}

func canDialTCP(host string, port uint16, timeout time.Duration) bool {
	if host == "" {
		return false
	}

	address := net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", address, timeout)
	stats.ObserveDCTCPHandshake(host, fmt.Sprintf("role_check:%d", port), time.Since(start), err)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func uniqueSRVRecords(records []*net.SRV) []*net.SRV {
	if len(records) <= 1 {
		return records
	}

	seen := make(map[string]struct{}, len(records))
	unique := make([]*net.SRV, 0, len(records))
	for _, record := range records {
		if record == nil {
			continue
		}

		key := strings.ToLower(strings.TrimSpace(record.Target)) + "|" +
			strconv.FormatUint(uint64(record.Port), 10) + "|" +
			strconv.FormatUint(uint64(record.Priority), 10) + "|" +
			strconv.FormatUint(uint64(record.Weight), 10)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, record)
	}

	return unique
}

// DiscoverDomain discovers both LDAP DCs and Kerberos KDCs for a domain.
// This combines DiscoverDC (for LDAP) and DiscoverKDC (for Kerberos) to build
// a complete picture of domain infrastructure capabilities.
// Both discoveries run in parallel to optimize performance.
func DiscoverDomain(dnsDomain string) error {
	if dnsDomain == "" {
		return fmt.Errorf("domain name required for discovery")
	}

	var wg sync.WaitGroup

	// Discover LDAP DCs in parallel
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := DiscoverDC(dnsDomain); err != nil {
			logging.Warnf("%s LDAP DC discovery failed for %s: %v", domainLogPrefix(dnsDomain), dnsDomain, err)
		}
	}()

	// Discover Kerberos KDCs in parallel
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := DiscoverKDC(dnsDomain); err != nil {
			logging.Warnf("%s Kerberos KDC discovery failed for %s: %v", domainLogPrefix(dnsDomain), dnsDomain, err)
		}
	}()

	// Wait for both discoveries to complete
	wg.Wait()

	PersistStateToPersistStore()

	// Return success even if one fails - continue if at least one succeeds
	return nil
}
