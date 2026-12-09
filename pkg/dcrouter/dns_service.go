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

	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
)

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
	router.CheckRole(context.Background(), host, port, role, func(_ context.Context, host string, port uint16) bool { return dialFn(host, port) })
}

// ResolveDCIPs resolves DC hostnames to IP addresses using DNS.
// KEPT IN DCROUTER: Context-specific helper for DC operations.
func ResolveDCIPs(appLogger *logging.Logger, host string) ([]string, error) {
	if host == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	addresses, err := dns.LookupHostCachedContext(ctx, appLogger, host)
	if err != nil {
		return addresses, fmt.Errorf("resolve domain controller addresses: %w", err)
	}
	return addresses, nil
}

// DiscoverDC attempts to discover a domain controller via DNS SRV records.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// KEPT IN DCROUTER: Requires domain routing logic (GetDomainRouter, UpdateRouterSite, site selection).
func (o *Owner) DiscoverDC(dnsDomain string, resolver DiscoveryResolver) (string, error) {
	return o.DiscoverDCWithResolver(dnsDomain, resolver)
}

// GetDC is a convenience function that discovers a domain controller via DNS SRV records.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// This is equivalent to DiscoverDC and is the recommended API for new code.
func (o *Owner) GetDC(dnsDomain string, resolver DiscoveryResolver) (string, error) {
	return o.DiscoverDCWithResolver(dnsDomain, resolver)
}

// DiscoverDCWithResolver attempts to discover a domain controller using the provided resolver.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
// After successful SRV discovery for the resolver's PrimaryDomain, discovery
// updates its default lookup domain if it exposes a setter or a tier manager.
func (o *Owner) DiscoverDCWithResolver(dnsDomain string, resolver DiscoveryResolver) (string, error) {
	server, err := o.discoverDCWithResolverContext(context.Background(), dnsDomain, resolver)
	if server != "" && err != nil {
		return server, nil //nolint:nilerr // Preserve the legacy best-effort fallback; context-aware discovery retains the cause.
	}
	return server, err
}

func (o *Owner) discoverDCWithResolverContext(parent context.Context, dnsDomain string, resolver DiscoveryResolver) (string, error) {
	dnsDomain = strings.TrimSuffix(strings.TrimSpace(dnsDomain), ".")
	if dnsDomain == "" {
		return "", errors.New("domain name required for LDAP discovery")
	}
	if err := parent.Err(); err != nil {
		return "", fmt.Errorf("start LDAP controller discovery: %w", err)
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
	observeDiscovery(resolver, dnsDomain, time.Since(dnsStart), err)
	if ctx.Err() != nil {
		return "", fmt.Errorf("look up LDAP controller service records: %w", ctx.Err())
	}
	if err != nil || len(addrs) == 0 {
		// Fallback: try to connect directly to domain name on port 389
		return fmt.Sprintf("ldap://%s:389", dnsDomain), err
	}
	addrs = uniqueSRVRecords(addrs)
	if len(addrs) == 0 {
		return fmt.Sprintf("ldap://%s:389", dnsDomain), fmt.Errorf("no usable LDAP SRV records found for %s", service)
	}

	setPrimaryLookupDomain(resolver, dnsDomain)

	router := o.GetDomainRouter(dnsDomain)
	resolve := func(host string) ([]string, error) { return resolver.LookupHost(ctx, host) }
	UpdateDomainSRV(o.logger, router, addrs, resolve, resolver)
	if err := o.markLDAPCandidates(ctx, router, addrs); err != nil {
		return "", err
	}
	if err := o.updateLDAPDiscoverySite(ctx, dnsDomain, resolver, router); err != nil {
		return "", err
	}

	selected, ok := router.GetLocalSiteDc()
	if !ok {
		selected, ok = router.GetDC()
	}
	if ok && selected.FQDN != "" {
		dnsDomain = selected.FQDN
	}
	return fmt.Sprintf("ldap://%s:389", dnsDomain), nil
}

func (o *Owner) updateLDAPDiscoverySite(ctx context.Context, domain string, resolver DiscoveryResolver, router *Router) error {
	site := o.GetDomainSite(domain)
	if site == "" {
		return nil
	}
	answer, siteErr := lookupSite(ctx, domain, site, resolver)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("discover ldap site: %w", err)
	}
	if siteErr == nil && len(answer.records) > 0 {
		updateResolvedSite(o.logger, router, site, answer, resolver)
	}
	return nil
}

func setPrimaryLookupDomain(resolver DiscoveryResolver, domain string) {
	configured, ok := resolver.(interface{ PrimaryDomain() string })
	if !ok || domainname.Normalize(domain) != domainname.Normalize(configured.PrimaryDomain()) {
		return
	}
	if setter, ok := resolver.(interface{ SetDefaultLookupDomain(string) }); ok {
		setter.SetDefaultLookupDomain(domain)
		return
	}
	if legacy, ok := resolver.(dns.Resolver); ok {
		if tiers := legacy.GetServerTierManager(); tiers != nil {
			tiers.SetDefaultLookupDomain(domain)
		}
	}
}

func (o *Owner) markLDAPCandidates(ctx context.Context, router *Router, addrs []*net.SRV) error {
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}

		port := uint16(serviceport.LDAP)
		if addr.Port != 0 {
			port = addr.Port
		}

		if err := ctx.Err(); err != nil {
			return fmt.Errorf("finish LDAP controller candidate resolution: %w", err)
		}
		markRoleAfterTCPCheck(router, host, port, DCRoleLDAP, func(host string, port uint16) bool {
			return o.canDialTCPContext(ctx, host, port)
		})
	}
	return nil
}

// DiscoverKDC attempts to discover a Kerberos KDC via DNS SRV records.
// It queries for _kerberos._tcp.dc._msdcs.DOMAIN SRV records and returns the first available KDC.
// KEPT IN DCROUTER: Domain-context specific KDC discovery for the target domain.
func (o *Owner) DiscoverKDC(dnsDomain string, resolver DiscoveryResolver) (string, error) {
	return o.DiscoverKDCWithResolver(dnsDomain, resolver)
}

// DiscoverKDCWithResolver performs KDC discovery using the provided DNS resolver.
// KEPT IN DCROUTER: Domain-context specific KDC discovery for the target domain.
func (o *Owner) DiscoverKDCWithResolver(dnsDomain string, resolver DiscoveryResolver) (string, error) {
	server, err := o.discoverKDCWithResolverContext(context.Background(), dnsDomain, resolver)
	if server != "" && err != nil {
		return server, nil //nolint:nilerr // Preserve the legacy best-effort fallback; context-aware discovery retains the cause.
	}
	return server, err
}

func (o *Owner) discoverKDCWithResolverContext(parent context.Context, dnsDomain string, resolver DiscoveryResolver) (string, error) {
	dnsDomain = strings.TrimSuffix(strings.TrimSpace(dnsDomain), ".")
	if dnsDomain == "" {
		return "", errors.New("domain name required for KDC discovery")
	}
	if err := parent.Err(); err != nil {
		return "", fmt.Errorf("start KDC discovery: %w", err)
	}

	fallbackKDC := dnsDomain + ":88"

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
	observeDiscovery(resolver, dnsDomain, time.Since(dnsStart), err)
	if ctx.Err() != nil {
		return "", fmt.Errorf("look up Kerberos service records: %w", ctx.Err())
	}

	if err != nil {
		// Non-recursive fallback on lookup error
		return fallbackKDC, fmt.Errorf("resolve Kerberos service record (using fallback): %w", err)
	}

	addrs = uniqueSRVRecords(addrs)

	if len(addrs) == 0 {
		return "", fmt.Errorf("no Kerberos SRV records found for %s", service)
	}
	if err := o.recordDiscoveredKDCs(ctx, dnsDomain, addrs); err != nil {
		return "", err
	}
	kdc := addrs[0]
	port := uint16(serviceport.Kerberos)
	if kdc.Port != 0 {
		port = kdc.Port
	}
	return fmt.Sprintf("%s:%d", strings.TrimSuffix(kdc.Target, "."), port), nil
}

func (o *Owner) recordDiscoveredKDCs(ctx context.Context, dnsDomain string, addrs []*net.SRV) error {
	router := o.GetDomainRouter(dnsDomain)
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		port := uint16(serviceport.Kerberos)
		if addr.Port != 0 {
			port = addr.Port
		}
		if ctx.Err() != nil {
			return fmt.Errorf("finish KDC candidate resolution: %w", ctx.Err())
		}
		markRoleAfterTCPCheck(router, host, port, DCRoleKRB, func(host string, port uint16) bool {
			return o.canDialTCPContext(ctx, host, port)
		})
		router.SetPreference(host, DCRoleKRB, addr.Priority, addr.Weight)
	}
	return nil
}

func (o *Owner) canDialTCPContext(ctx context.Context, host string, port uint16) bool {
	dialer := net.Dialer{Timeout: roleCheckTimeout, Control: o.LoopGuard().Control}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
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
func (o *Owner) DiscoverDomain(dnsDomain string, resolver *dns.CachingResolver) error {
	return o.DiscoverDomainContext(context.Background(), dnsDomain, resolver)
}

// DiscoverDomainContext refreshes the LDAP and Kerberos topology for a domain.
func (o *Owner) DiscoverDomainContext(ctx context.Context, domain string, resolver *dns.CachingResolver) error {
	domain = domainname.Normalize(domain)
	if domain == "" {
		return errors.New("domain name required for discovery")
	}
	if resolver == nil {
		resolver = dns.NewResolverWithOptions(o.logger, dns.ResolverOptions{PrimaryDomain: domain, Topology: o.DNSProvider(domain)})
	}
	router := o.GetDomainRouter(domain)
	err := router.Discover(ctx, func(ctx context.Context) error {
		queries := []string{"_ldap._tcp.dc._msdcs." + domain, "_kerberos._tcp.dc._msdcs." + domain, "_kerberos._tcp." + domain}
		if site := o.GetDomainSite(domain); site != "" {
			queries = append(queries, fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, domain))
		}
		dcs := router.GetAllDCs()
		hosts := make([]string, 0, len(dcs))
		for _, dc := range dcs {
			hosts = append(hosts, dc.FQDN)
		}
		resolver.InvalidateDiscoveryRecords(queries, hosts)
		var ldapErr, krbErr error
		var workers sync.WaitGroup
		workers.Add(2)
		go func() { defer workers.Done(); _, ldapErr = o.discoverDCWithResolverContext(ctx, domain, resolver) }()
		go func() { defer workers.Done(); _, krbErr = o.discoverKDCWithResolverContext(ctx, domain, resolver) }()
		workers.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		o.PersistStateToPersistStore()
		return errors.Join(ldapErr, krbErr)
	})
	if err != nil {
		return fmt.Errorf("discover domain controllers and KDCs: %w", err)
	}
	return nil
}

func observeDiscovery(resolver DiscoveryResolver, domain string, elapsed time.Duration, err error) {
	if observer, ok := resolver.(interface {
		ObserveDiscovery(string, time.Duration, error)
	}); ok {
		observer.ObserveDiscovery(domain, elapsed, err)
	}
}
