package dcrouter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/stats"
	"golang.org/x/sync/singleflight"
)

var roleCheckSingleflight singleflight.Group

const (
	discoveryTimeout      = 5 * time.Second
	roleCheckTimeout      = 2 * time.Second
	discoverySuccessDelay = 30 * time.Second
	discoveryFailureDelay = time.Second
)

func markRoleAfterTCPCheck(router *Router, host string, port uint16, role DCRole, dialFn func(string, uint16) bool) {
	if router == nil || host == "" || dialFn == nil {
		return
	}

	key := fmt.Sprintf("rolecheck|tcp|%s|%s|%d", strings.ToLower(host), roleName(role), port)
	result, _, shared := roleCheckSingleflight.Do(key, func() (interface{}, error) {
		return dialFn(host, port), nil
	})

	reachable, _ := result.(bool)
	if router.debugLoggingEnabled() && shared {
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
	server, err := discoverDCWithResolverContext(context.Background(), dnsDomain, resolver)
	if server != "" && err != nil {
		return server, nil //nolint:nilerr // Preserve the legacy best-effort fallback; context-aware discovery retains the cause.
	}
	return server, err
}

func discoverDCWithResolverContext(parent context.Context, dnsDomain string, resolver dns.Resolver) (string, error) {
	dnsDomain = strings.TrimSuffix(strings.TrimSpace(dnsDomain), ".")
	if dnsDomain == "" {
		return "", fmt.Errorf("domain name required for LDAP discovery")
	}
	if err := parent.Err(); err != nil {
		return "", err
	}
	if resolver == nil {
		return fmt.Sprintf("ldap://%s:389", dnsDomain), nil
	}
	// Always use LDAP SRV record for discovery (Microsoft AD standard)
	service := "_ldap._tcp.dc._msdcs." + dnsDomain
	ctx, cancel := context.WithTimeout(parent, discoveryTimeout)
	defer cancel()

	// Query using the provided resolver (which handles caching internally)
	dnsStart := time.Now()
	_, addrs, err := resolver.LookupSRV(ctx, service)
	stats.ObserveDCDNSQuery(dnsDomain, service, "dcrouter.DiscoverDCWithResolver", time.Since(dnsStart), err)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil || len(addrs) == 0 {
		// Fallback: try to connect directly to domain name on port 389
		return fmt.Sprintf("ldap://%s:389", dnsDomain), err
	}
	addrs = uniqueSRVRecords(addrs)
	if len(addrs) == 0 {
		return fmt.Sprintf("ldap://%s:389", dnsDomain), fmt.Errorf("no usable LDAP SRV records found for %s", service)
	}

	// Update domain servers and router from SRV records
	UpdateDomainDNSServersFromSRV(dnsDomain, addrs)

	// Set as default lookup domain if this is the primary/joined domain
	if strings.EqualFold(dnsDomain, dns.GetPrimaryDNSDomain()) {
		if tiers := resolver.GetServerTierManager(); tiers != nil {
			tiers.SetDefaultLookupDomain(dnsDomain)
		}
	}

	router := GetDomainRouter(dnsDomain)
	resolve := func(host string) ([]string, error) { return resolver.LookupHost(ctx, host) }
	router.UpdateDomainSRV(addrs, resolve)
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

		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		markRoleAfterTCPCheck(router, host, port, DCRoleLDAP, func(host string, port uint16) bool { return canDialTCPContext(ctx, host, port) })
	}
	if site := GetDomainSite(dnsDomain); site != "" {
		_, siteRecords, siteErr := resolver.LookupSRV(ctx, fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, dnsDomain))
		if siteErr == nil && len(siteRecords) > 0 {
			router.updateSiteSRV(site, siteRecords, resolve)
		}
	}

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
	server, err := discoverKDCWithResolverContext(context.Background(), dnsDomain, resolver)
	if server != "" && err != nil {
		return server, nil //nolint:nilerr // Preserve the legacy best-effort fallback; context-aware discovery retains the cause.
	}
	return server, err
}

func discoverKDCWithResolverContext(parent context.Context, dnsDomain string, resolver dns.Resolver) (string, error) {
	dnsDomain = strings.TrimSuffix(strings.TrimSpace(dnsDomain), ".")
	if dnsDomain == "" {
		return "", fmt.Errorf("domain name required for KDC discovery")
	}
	if err := parent.Err(); err != nil {
		return "", err
	}

	fallbackKDC := fmt.Sprintf("%s:88", dnsDomain)

	if resolver == nil {
		// Non-recursive fallback when resolver is unavailable
		return fallbackKDC, nil
	}

	ctx, cancel := context.WithTimeout(parent, discoveryTimeout)
	defer cancel()

	// Look up Kerberos KDC via AD DC-scoped SRV records
	service := "_kerberos._tcp.dc._msdcs." + dnsDomain
	dnsStart := time.Now()
	_, addrs, err := resolver.LookupSRV(ctx, service)
	stats.ObserveDCDNSQuery(dnsDomain, service, "dcrouter.DiscoverKDCWithResolver", time.Since(dnsStart), err)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		// Non-recursive fallback on lookup error
		return fallbackKDC, err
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

		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		markRoleAfterTCPCheck(router, host, port, DCRoleKRB, func(host string, port uint16) bool { return canDialTCPContext(ctx, host, port) })
		router.mu.Lock()
		entry := router._ensureEntry(host)
		if entry.preferences == nil {
			entry.preferences = make(map[DCRole]srvPreference)
		}
		entry.preferences[DCRoleKRB] = srvPreference{addr.Priority, addr.Weight}
		router.mu.Unlock()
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
	return canDialTCP(host, port, roleCheckTimeout)
}

func canDialTCPContext(ctx context.Context, host string, port uint16) bool {
	dialer := net.Dialer{Timeout: roleCheckTimeout, Control: netutil.GuardLocalProxyDial}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func canDialLDAPTCP(host string, port uint16) bool {
	return canDialTCP(host, port, roleCheckTimeout)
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
	if len(records) == 0 {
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
	return DiscoverDomainContext(context.Background(), dnsDomain)
}

func DiscoverDomainContext(ctx context.Context, domain string) error {
	domain = normalizeDomain(domain)
	if domain == "" {
		return fmt.Errorf("domain name required for discovery")
	}
	return GetDomainRouter(domain).discover(ctx, func(ctx context.Context) error {
		queries := []string{"_ldap._tcp.dc._msdcs." + domain, "_kerberos._tcp.dc._msdcs." + domain, "_kerberos._tcp." + domain}
		if site := GetDomainSite(domain); site != "" {
			queries = append(queries, fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, domain))
		}
		hosts := make([]string, 0)
		for _, dc := range GetDomainRouter(domain).GetAllDCs() {
			hosts = append(hosts, dc.FQDN)
		}
		dns.InvalidateDiscoveryRecords(queries, hosts)
		resolver := dns.GetResolver()
		var ldapErr, krbErr error
		var workers sync.WaitGroup
		workers.Add(2)
		go func() { defer workers.Done(); _, ldapErr = discoverDCWithResolverContext(ctx, domain, resolver) }()
		go func() { defer workers.Done(); _, krbErr = discoverKDCWithResolverContext(ctx, domain, resolver) }()
		workers.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		PersistStateToPersistStore()
		return errors.Join(ldapErr, krbErr)
	})
}

func (r *Router) discover(ctx context.Context, fn func(context.Context) error) error {
	_, err, _ := r.discoveryFlights.Do(ctx, "discovery", func(ctx context.Context) (any, error) {
		r.mu.RLock()
		next, prior := r.discoveryNext, r.discoveryErr
		r.mu.RUnlock()
		if time.Now().Before(next) {
			return nil, prior
		}
		err := fn(ctx)
		if ctx.Err() == nil {
			delay := discoverySuccessDelay
			if err != nil {
				delay = discoveryFailureDelay
			}
			r.mu.Lock()
			r.discoveryNext, r.discoveryErr = time.Now().Add(delay), err
			r.mu.Unlock()
		}
		return nil, err
	})
	return err
}
