package dcrouter

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

// RouterDNSProvider exposes an owner's DNS topology and endpoint health.
type RouterDNSProvider struct {
	owner         *Owner
	primaryDomain string
}

// BeginDNSAttempt starts routing health accounting for a DNS query endpoint.
func (p RouterDNSProvider) BeginDNSAttempt(query, server string) (func(error), bool) {
	domain := p.primaryDomain
	matchedLength := 0
	query = normalizeDomain(query)
	for _, candidate := range p.owner.GetKnownDomains() {
		if (query == candidate || strings.HasSuffix(query, "."+candidate)) && len(candidate) > matchedLength {
			domain, matchedLength = candidate, len(candidate)
		}
	}
	router := p.owner.GetDomainRouter(domain)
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

// Owner holds the live DC routes, site preferences and persistence binding for
// one application runtime. Use NewOwner to create an independent instance.
type Owner struct {
	logger *logging.Logger

	guard         *netutil.LoopGuard
	mu            sync.RWMutex
	debugUpdateMu sync.Mutex // Serialize propagation after releasing mu.
	routers       map[string]*Router
	debugEnabled  bool
	primaryDomain string
	sites         siteState
	persistence   *persistenceBinding
}

// NewOwner creates empty routing state.
func NewOwner(appLogger *logging.Logger) *Owner {
	return NewOwnerWithLoopGuard(appLogger, nil)
}

// NewOwnerWithLoopGuard uses guard for DC role probes in this runtime.
func NewOwnerWithLoopGuard(appLogger *logging.Logger, guard *netutil.LoopGuard) *Owner {
	return &Owner{
		logger:  appLogger,
		guard:   guard,
		routers: make(map[string]*Router),
		sites: siteState{
			servers: make(map[string][]string),
			names:   make(map[string]string),
			ips:     make(map[string]string),
		},
	}
}

// LoopGuard returns the guard shared by this runtime's discovery and proxies.
func (o *Owner) LoopGuard() *netutil.LoopGuard {
	if o == nil {
		return nil
	}
	return o.guard
}

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func (o *Owner) domainLogPrefix(domain string) string {
	normalized := normalizeDomain(domain)
	if normalized == "" {
		return "[DCROUTER]"
	}

	o.mu.RLock()
	primary := o.primaryDomain
	o.mu.RUnlock()

	if primary == "" || normalized == primary {
		return "[DCROUTER]"
	}
	return fmt.Sprintf("[DCROUTER:%s]", normalized)
}

// SetPrimaryDomain configures the primary AD DNS domain used for log-prefix differentiation.
// Routers for non-primary domains (trusted domains) use [DCROUTER:<domain>] log prefix.
func (o *Owner) SetPrimaryDomain(dnsDomain string) {
	normalized := normalizeDomain(dnsDomain)
	if normalized == "" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.primaryDomain == "" {
		o.primaryDomain = normalized
	}
}

// DNSProvider returns the router-backed DNS topology provider.
func (o *Owner) DNSProvider(primaryDomain string) RouterDNSProvider {
	return RouterDNSProvider{owner: o, primaryDomain: normalizeDomain(primaryDomain)}
}

// Domains returns the normalized domains with registered routers.
func (p RouterDNSProvider) Domains() []string {
	return p.owner.GetKnownDomains()
}

// DNSServers returns the DNS-capable controller addresses for domain.
func (p RouterDNSProvider) DNSServers(domain string) []string {
	normalizedDomain := strings.TrimSuffix(strings.ToLower(domain), ".")
	if normalizedDomain == "" {
		return nil
	}

	router, ok := p.owner.lookup(normalizedDomain)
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
func (o *Owner) GetDomainRouter(dnsDomain string) *Router {
	if dnsDomain == "" {
		o.mu.RLock()
		enableDebug := o.debugEnabled
		o.mu.RUnlock()

		router := NewRouter(o.logger)
		if enableDebug {
			router.SetDebug(true)
		}
		return router
	}
	key := normalizeDomain(dnsDomain)
	o.mu.Lock()
	if router, ok := o.routers[key]; ok {
		o.mu.Unlock()
		return router
	}
	enableDebug := o.debugEnabled
	router := newRouter(o.logger, key, enableDebug, o)
	o.routers[key] = router
	o.mu.Unlock()

	if enableDebug {
		o.logger.Infof("%s Debug logging enabled for router", router.LogPrefix())
	}
	return router
}

// SetDCRouterDebug enables or disables debug logging for all DC routers.
func (o *Owner) SetDCRouterDebug(enabled bool) {
	o.debugUpdateMu.Lock()
	defer o.debugUpdateMu.Unlock()
	o.mu.Lock()
	o.debugEnabled = enabled
	routes := make([]*Router, 0, len(o.routers))
	for _, router := range o.routers {
		routes = append(routes, router)
	}
	o.mu.Unlock()

	// Enable debug on any existing routers
	for _, router := range routes {
		router.SetDebug(enabled)
	}

	if enabled {
		o.logger.Infof("[DCROUTER] Debug enabled (further routers in this runtime will have debug enabled)")
	}
}

// GetKRBServersForDomain returns unique Kerberos server hostnames for a domain.
//
// Primary source is DCs explicitly marked with DCRoleKRB. If no such DCs are
// currently marked (for example due to transient role-probing limits), this
// falls back to LDAP-enabled DCs so krb5 configuration generation can still use
// discovered domain controllers.
func (o *Owner) GetKRBServersForDomain(dnsDomain string) []string {
	normalizedDomain := strings.TrimSuffix(strings.ToLower(dnsDomain), ".")
	if normalizedDomain == "" {
		return nil
	}

	router, ok := o.lookup(normalizedDomain)
	if !ok || router == nil {
		return nil
	}

	dcs := router.GetAllDCsWithRole(DCRoleKRB)
	if len(dcs) == 0 {
		o.logger.Warnf("%s GetKRBServersForDomain: no KRB-marked DCs for %s, falling back to LDAP-marked DCs", o.domainLogPrefix(normalizedDomain), normalizedDomain)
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
func (o *Owner) GetKnownDomains() []string {
	o.mu.RLock()
	defer o.mu.RUnlock()

	domains := make([]string, 0, len(o.routers))
	for domain := range o.routers {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains
}

func (o *Owner) lookup(domain string) (*Router, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	router, ok := o.routers[domain]
	return router, ok
}
