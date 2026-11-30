package dcrouter

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// RouterDNSProvider exposes DNS topology and endpoint health from the router registry.
type RouterDNSProvider struct {
	primaryDomain string
}

// BeginDNSAttempt starts routing health accounting for a DNS query endpoint.
func (p RouterDNSProvider) BeginDNSAttempt(query, server string) (func(error), bool) {
	domain := p.primaryDomain
	matchedLength := 0
	query = normalizeDomain(query)
	for _, candidate := range GetKnownDomains() {
		if (query == candidate || strings.HasSuffix(query, "."+candidate)) && len(candidate) > matchedLength {
			domain, matchedLength = candidate, len(candidate)
		}
	}
	router := GetDomainRouter(domain)
	host := server
	address := server
	if parsed, _, err := net.SplitHostPort(server); err == nil {
		address = parsed
	}
	for _, dc := range router.GetAllDCsWithRole(DCRoleDNS) {
		for _, ip := range dc.IPs {
			if ip.String() == address {
				host = strings.ToLower(dc.FQDN)
			}
		}
	}
	attempt, ok := router.BeginAttempt(host, DCRoleDNS)
	return func(err error) { router.FinishAttempt(attempt, err) }, ok
}

type routerRegistry struct {
	mu            sync.RWMutex
	debugUpdateMu sync.Mutex // Serialize propagation after releasing mu.
	routers       map[string]*Router
	debugEnabled  bool
	primaryDomain string
	sites         siteState
	persistence   *persistenceBinding
}

var registry = routerRegistry{
	routers: make(map[string]*Router),
	sites: siteState{
		servers: make(map[string][]string),
		names:   make(map[string]string),
		ips:     make(map[string]string),
	},
}

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func domainLogPrefix(domain string) string {
	normalized := normalizeDomain(domain)
	if normalized == "" {
		return "[DCROUTER]"
	}

	registry.mu.RLock()
	primary := registry.primaryDomain
	registry.mu.RUnlock()

	if primary == "" || normalized == primary {
		return "[DCROUTER]"
	}
	return fmt.Sprintf("[DCROUTER:%s]", normalized)
}

// SetPrimaryDomain configures the primary AD DNS domain used for log-prefix differentiation.
// Routers for non-primary domains (trusted domains) use [DCROUTER:<domain>] log prefix.
func SetPrimaryDomain(dnsDomain string) {
	normalized := normalizeDomain(dnsDomain)
	if normalized == "" {
		return
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.primaryDomain == "" {
		registry.primaryDomain = normalized
	}
}

// DNSProvider returns the router-backed DNS topology provider.
func DNSProvider(primaryDomain string) RouterDNSProvider {
	return RouterDNSProvider{primaryDomain: normalizeDomain(primaryDomain)}
}

// Domains returns the normalized domains with registered routers.
func (RouterDNSProvider) Domains() []string {
	return GetKnownDomains()
}

// DNSServers returns the DNS-capable controller addresses for domain.
func (RouterDNSProvider) DNSServers(domain string) []string {
	normalizedDomain := strings.TrimSuffix(strings.ToLower(domain), ".")
	if normalizedDomain == "" {
		return nil
	}

	router, ok := registry.lookup(normalizedDomain)
	if !ok || router == nil {
		return nil
	}

	dcs := router.GetAllDCsWithRole(DCRoleDNS)
	servers := make([]string, 0)
	seen := make(map[string]struct{})
	for _, dc := range dcs {
		for _, ip := range dc.IPs {
			ipStr := ip.String()
			if _, exists := seen[ipStr]; exists {
				continue
			}
			seen[ipStr] = struct{}{}
			servers = append(servers, ipStr)
		}
	}
	return servers
}

// GetDomainRouter returns the DC router for a domain, creating one if needed.
// Router manages domain controller selection and preference ordering per domain.
func GetDomainRouter(dnsDomain string) *Router {
	if dnsDomain == "" {
		registry.mu.RLock()
		enableDebug := registry.debugEnabled
		registry.mu.RUnlock()

		router := NewRouter()
		if enableDebug {
			router.SetDebug(true)
		}
		return router
	}
	key := normalizeDomain(dnsDomain)
	registry.mu.Lock()
	if router, ok := registry.routers[key]; ok {
		registry.mu.Unlock()
		return router
	}
	enableDebug := registry.debugEnabled
	router := newRouter(key, enableDebug)
	registry.routers[key] = router
	registry.mu.Unlock()

	if enableDebug {
		logging.Infof("%s Debug logging enabled for router", router.LogPrefix())
	}
	return router
}

// SetDCRouterDebug enables or disables debug logging for all DC routers.
func SetDCRouterDebug(enabled bool) {
	registry.debugUpdateMu.Lock()
	defer registry.debugUpdateMu.Unlock()
	registry.mu.Lock()
	registry.debugEnabled = enabled
	routes := make([]*Router, 0, len(registry.routers))
	for _, router := range registry.routers {
		routes = append(routes, router)
	}
	registry.mu.Unlock()

	// Enable debug on any existing routers
	for _, router := range routes {
		router.SetDebug(enabled)
	}

	if enabled {
		logging.Infof("[DCROUTER] Global debug enabled (further routers created will have debug enabled)")
	}
}

// GetKRBServersForDomain returns unique Kerberos server hostnames for a domain.
//
// Primary source is DCs explicitly marked with DCRoleKRB. If no such DCs are
// currently marked (for example due to transient role-probing limits), this
// falls back to LDAP-enabled DCs so krb5 configuration generation can still use
// discovered domain controllers.
func GetKRBServersForDomain(dnsDomain string) []string {
	normalizedDomain := strings.TrimSuffix(strings.ToLower(dnsDomain), ".")
	if normalizedDomain == "" {
		return nil
	}

	router, ok := registry.lookup(normalizedDomain)
	if !ok || router == nil {
		return nil
	}

	dcs := router.GetAllDCsWithRole(DCRoleKRB)
	if len(dcs) == 0 {
		logging.Warnf("%s GetKRBServersForDomain: no KRB-marked DCs for %s, falling back to LDAP-marked DCs", domainLogPrefix(normalizedDomain), normalizedDomain)
		dcs = router.GetAllDCsWithRole(DCRoleLDAP)
	}
	servers := make([]string, 0, len(dcs))
	seen := make(map[string]struct{})
	for _, dc := range dcs {
		host := strings.TrimSpace(dc.FQDN)
		if host == "" {
			continue
		}
		key := strings.ToLower(host)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		servers = append(servers, host)
	}
	return servers
}

// GetKnownDomains returns discovered domains currently tracked by dcrouter.
func GetKnownDomains() []string {
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	domains := make([]string, 0, len(registry.routers))
	for domain := range registry.routers {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains
}

func (r *routerRegistry) lookup(domain string) (*Router, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	router, ok := r.routers[domain]
	return router, ok
}
