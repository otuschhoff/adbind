package dns

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// serverTierManager implements ServerTierManager interface.
type serverTierManager struct {
	mu            sync.RWMutex
	osServers     []string
	domainServers map[string][]string // domain -> server IPs
	siteServers   map[string][]string // "domain:site" -> server IPs
	siteName      map[string]string   // domain -> site
	defaultDomain string
	fallbackWait  time.Duration
	debug         bool
}

// NewServerTierManager creates a new server tier manager.
func NewServerTierManager(fallbackWait time.Duration) ServerTierManager {
	return &serverTierManager{
		domainServers: make(map[string][]string),
		siteServers:   make(map[string][]string),
		siteName:      make(map[string]string),
		fallbackWait:  fallbackWait,
	}
}

// SetDebug enables debug logging.
func (tm *serverTierManager) SetDebug(enabled bool) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.debug = enabled
}

// OSServers returns OS-configured DNS servers.
func (tm *serverTierManager) OSServers() []string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	result := make([]string, len(tm.osServers))
	copy(result, tm.osServers)
	return result
}

// SetOSServers updates OS server list.
func (tm *serverTierManager) SetOSServers(servers []string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.osServers = make([]string, len(servers))
	copy(tm.osServers, servers)
	if tm.debug {
		logging.Infof("[DNS-SERVERS] OS DNS servers set: %v", tm.osServers)
	}
}

// DomainServers returns discovered DC servers for a domain.
func (tm *serverTierManager) DomainServers(domain string) []string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	normalized := normalizeDomainKey(domain)
	if servers, ok := tm.domainServers[normalized]; ok {
		result := make([]string, len(servers))
		copy(result, servers)
		return result
	}
	return nil
}

// SetDomainServers updates domain server list.
func (tm *serverTierManager) SetDomainServers(domain string, servers []string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	normalized := normalizeDomainKey(domain)
	tm.domainServers[normalized] = make([]string, len(servers))
	copy(tm.domainServers[normalized], servers)
	if tm.debug {
		logging.Infof("[DNS-SERVERS] Domain DNS servers set for %s: %v", normalized, tm.domainServers[normalized])
	}
}

// SiteServers returns site-specific servers.
func (tm *serverTierManager) SiteServers(domain, site string) []string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	key := normalizeDomainKey(domain) + ":" + site
	if servers, ok := tm.siteServers[key]; ok {
		result := make([]string, len(servers))
		copy(result, servers)
		return result
	}
	return nil
}

// SetSiteServers updates site server list.
func (tm *serverTierManager) SetSiteServers(domain, site string, servers []string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	normalized := normalizeDomainKey(domain)
	key := normalized + ":" + site
	tm.siteServers[key] = make([]string, len(servers))
	copy(tm.siteServers[key], servers)
	if tm.debug {
		logging.Infof("[DNS-SERVERS] Site DNS servers set for %s (site=%s): %v", normalized, site, tm.siteServers[key])
	}
}

// LookupPlan returns (preferred, fallback) server lists for a domain.
// - If site is configured: preferred=site servers, fallback=domain servers
// - Otherwise: preferred=domain servers, fallback=OS servers
func (tm *serverTierManager) LookupPlan(domain string) (preferred, fallback []string) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	normalized := normalizeDomainKey(domain)
	matchDomain := tm.bestMatchDomain(normalized)
	if matchDomain == "" && tm.defaultDomain != "" {
		matchDomain = tm.defaultDomain
	}

	if matchDomain == "" {
		fallback = make([]string, len(tm.osServers))
		copy(fallback, tm.osServers)
		if tm.debug {
			logging.Debugf("[DNS-LOOKUP] Plan for %s: fallback=%v (OS only)", domain, fallback)
		}
		return
	}

	if site, ok := tm.siteName[matchDomain]; ok {
		siteKey := matchDomain + ":" + site
		if siteServers, exists := tm.siteServers[siteKey]; exists && len(siteServers) > 0 {
			preferred = make([]string, len(siteServers))
			copy(preferred, siteServers)

			if domainServers, exists := tm.domainServers[matchDomain]; exists && len(domainServers) > 0 {
				fallback = make([]string, len(domainServers))
				copy(fallback, domainServers)
			}

			if tm.debug && len(preferred) > 0 {
				logging.Infof("[DNS-LOOKUP] Plan for %s: preferred=%v (site), fallback=%v (domain)",
					domain, preferred, fallback)
			}
			return
		}
	}
	if domainServers, ok := tm.domainServers[matchDomain]; ok && len(domainServers) > 0 {
		preferred = make([]string, len(domainServers))
		copy(preferred, domainServers)

		fallback = make([]string, len(tm.osServers))
		copy(fallback, tm.osServers)

		if tm.debug {
			logging.Debugf("[DNS-LOOKUP] Plan for %s: preferred=%v (domain), fallback=%v (OS)",
				domain, preferred, fallback)
		}
		return
	}
	return
}

// LookupPlanWithReason returns (preferred, fallback) server lists for a domain, along with reason.
// - If site is configured: preferred=site servers (reason: site-specific), fallback=domain servers
// - Otherwise: preferred=domain servers (reason: domain DCs), fallback=OS servers
// - If no match: fallback=OS servers (reason: OS servers only)
func (tm *serverTierManager) LookupPlanWithReason(domain string) (preferred, fallback []string, reason *LookupPlanReason) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	reason = &LookupPlanReason{}
	normalized := normalizeDomainKey(domain)
	matchDomain := tm.bestMatchDomain(normalized)
	if matchDomain == "" && tm.defaultDomain != "" {
		matchDomain = tm.defaultDomain
	}

	reason.MatchedDomain = matchDomain

	if matchDomain == "" {
		fallback = make([]string, len(tm.osServers))
		copy(fallback, tm.osServers)
		reason.PreferredReason = "no domain match"
		reason.FallbackReason = "OS servers only"
		if tm.debug {
			logging.Debugf("[DNS-LOOKUP] Plan for %s: fallback=%v (OS only)", domain, fallback)
		}
		return
	}

	if site, ok := tm.siteName[matchDomain]; ok {
		siteKey := matchDomain + ":" + site
		if siteServers, exists := tm.siteServers[siteKey]; exists && len(siteServers) > 0 {
			preferred = make([]string, len(siteServers))
			copy(preferred, siteServers)

			if domainServers, exists := tm.domainServers[matchDomain]; exists && len(domainServers) > 0 {
				fallback = make([]string, len(domainServers))
				copy(fallback, domainServers)
				reason.FallbackReason = "domain DCs"
			}

			reason.PreferredReason = fmt.Sprintf("site-specific (%s)", site)
			if tm.debug && len(preferred) > 0 {
				logging.Infof("[DNS-LOOKUP] Plan for %s: preferred=%v (site), fallback=%v (domain)",
					domain, preferred, fallback)
			}
			return
		}
	}
	if domainServers, ok := tm.domainServers[matchDomain]; ok && len(domainServers) > 0 {
		preferred = make([]string, len(domainServers))
		copy(preferred, domainServers)

		fallback = make([]string, len(tm.osServers))
		copy(fallback, tm.osServers)

		reason.PreferredReason = "domain DCs"
		reason.FallbackReason = "OS servers"
		if tm.debug {
			logging.Debugf("[DNS-LOOKUP] Plan for %s: preferred=%v (domain), fallback=%v (OS)",
				domain, preferred, fallback)
		}
		return
	}
	return
}

// SetSitePreference configures site-first lookup for a domain.
func (tm *serverTierManager) SetSitePreference(domain, site string) error {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	normalized := normalizeDomainKey(domain)
	tm.siteName[normalized] = site
	if tm.debug {
		logging.Infof("[DNS-LOOKUP] Site preference set for %s: %s", normalized, site)
	}
	return nil
}

// SetDefaultLookupDomain configures a default domain to use when no domain matches.
func (tm *serverTierManager) SetDefaultLookupDomain(domain string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	normalized := normalizeDomainKey(domain)
	tm.defaultDomain = normalized
	if tm.debug && normalized != "" {
		logging.Infof("[DNS-LOOKUP] Default lookup domain set: %s", normalized)
	}
}

func (tm *serverTierManager) bestMatchDomain(name string) string {
	if name == "" {
		return ""
	}

	best := ""
	for domain := range tm.domainServers {
		if isDomainMatch(name, domain) && len(domain) > len(best) {
			best = domain
		}
	}
	for domain := range tm.siteName {
		if isDomainMatch(name, domain) && len(domain) > len(best) {
			best = domain
		}
	}
	for key := range tm.siteServers {
		parts := strings.SplitN(key, ":", 2)
		if len(parts) != 2 {
			continue
		}
		domain := parts[0]
		if isDomainMatch(name, domain) && len(domain) > len(best) {
			best = domain
		}
	}
	return best
}

func normalizeDomainKey(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}

func isDomainMatch(name, domain string) bool {
	if name == "" || domain == "" {
		return false
	}
	if name == domain {
		return true
	}
	return strings.HasSuffix(name, "."+domain)
}

// removeServers removes the 'remove' list from the 'source' list.
func removeServers(source, remove []string) []string {
	if len(remove) == 0 {
		result := make([]string, len(source))
		copy(result, source)
		return result
	}

	// Build a map of servers to remove for O(1) lookup
	removeMap := make(map[string]bool)
	for _, s := range remove {
		removeMap[strings.ToLower(s)] = true
	}

	// Filter source list
	result := make([]string, 0, len(source))
	for _, s := range source {
		if !removeMap[strings.ToLower(s)] {
			result = append(result, s)
		}
	}
	return result
}
