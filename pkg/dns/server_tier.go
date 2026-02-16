package dns

import (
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
	if servers, ok := tm.domainServers[domain]; ok {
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
	tm.domainServers[domain] = make([]string, len(servers))
	copy(tm.domainServers[domain], servers)
	if tm.debug {
		logging.Infof("[DNS-SERVERS] Domain DNS servers set for %s: %v", domain, tm.domainServers[domain])
	}
}

// SiteServers returns site-specific servers.
func (tm *serverTierManager) SiteServers(domain, site string) []string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	key := domain + ":" + site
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
	key := domain + ":" + site
	tm.siteServers[key] = make([]string, len(servers))
	copy(tm.siteServers[key], servers)
	if tm.debug {
		logging.Infof("[DNS-SERVERS] Site DNS servers set for %s (site=%s): %v", domain, site, tm.siteServers[key])
	}
}

// LookupPlan returns (preferred, fallback) server lists for a domain.
// - If site is configured: preferred=site servers, fallback=domain servers
// - Otherwise: preferred=domain servers, fallback=OS servers
func (tm *serverTierManager) LookupPlan(domain string) (preferred, fallback []string) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	// Check if site preference is set
	if site, ok := tm.siteName[domain]; ok {
		siteKey := domain + ":" + site
		if siteServers, exists := tm.siteServers[siteKey]; exists && len(siteServers) > 0 {
			// Site servers as preferred, domain servers as fallback
			preferred = make([]string, len(siteServers))
			copy(preferred, siteServers)

			if domainServers, exists := tm.domainServers[domain]; exists && len(domainServers) > 0 {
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

	// No site preference or site servers not available
	// Use domain servers as preferred, OS servers as fallback
	if domainServers, ok := tm.domainServers[domain]; ok && len(domainServers) > 0 {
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

	// Fallback to OS servers only
	fallback = make([]string, len(tm.osServers))
	copy(fallback, tm.osServers)

	if tm.debug {
		logging.Debugf("[DNS-LOOKUP] Plan for %s: fallback=%v (OS only)", domain, fallback)
	}
	return
}

// SetSitePreference configures site-first lookup for a domain.
func (tm *serverTierManager) SetSitePreference(domain, site string) error {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	tm.siteName[domain] = site
	if tm.debug {
		logging.Infof("[DNS-LOOKUP] Site preference set for %s: %s", domain, site)
	}
	return nil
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
