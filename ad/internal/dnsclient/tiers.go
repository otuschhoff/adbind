package dnsclient

import (
	"strings"
	"sync"
	"time"
)

// Tiers implements ServerTierManager interface.
type Tiers struct {
	log           func(string, string, ...any)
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
func NewTiers(fallbackWait time.Duration, log func(string, string, ...any)) *Tiers {
	return &Tiers{
		log:           log,
		domainServers: make(map[string][]string),
		siteServers:   make(map[string][]string),
		siteName:      make(map[string]string),
		fallbackWait:  fallbackWait,
	}
}

// SetDebug enables debug logging.
func (tm *Tiers) SetDebug(enabled bool) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.debug = enabled
}

// OSServers returns OS-configured DNS servers.
func (tm *Tiers) OSServers() []string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	result := make([]string, len(tm.osServers))
	copy(result, tm.osServers)
	return result
}

// SetOSServers updates OS server list.
func (tm *Tiers) SetOSServers(servers []string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.osServers = make([]string, len(servers))
	copy(tm.osServers, servers)
	if tm.debug {
		tm.logf("info", "[DNS-SERVERS] OS DNS servers set: %v", tm.osServers)
	}
}

// DomainServers returns discovered DC servers for a domain.
func (tm *Tiers) DomainServers(domain string) []string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	normalized := NormalizeDomainKey(domain)
	if servers, ok := tm.domainServers[normalized]; ok {
		result := make([]string, len(servers))
		copy(result, servers)
		return result
	}
	return nil
}

// SetDomainServers updates domain server list.
func (tm *Tiers) SetDomainServers(domain string, servers []string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	normalized := NormalizeDomainKey(domain)
	tm.domainServers[normalized] = make([]string, len(servers))
	copy(tm.domainServers[normalized], servers)
	if tm.debug {
		tm.logf("info", "[DNS-SERVERS] Domain DNS servers set for %s: %v", normalized, tm.domainServers[normalized])
	}
}

// SiteServers returns site-specific servers.
func (tm *Tiers) SiteServers(domain, site string) []string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	key := NormalizeDomainKey(domain) + ":" + site
	if servers, ok := tm.siteServers[key]; ok {
		result := make([]string, len(servers))
		copy(result, servers)
		return result
	}
	return nil
}

// SetSiteServers updates site server list.
func (tm *Tiers) SetSiteServers(domain, site string, servers []string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	normalized := NormalizeDomainKey(domain)
	key := normalized + ":" + site
	tm.siteServers[key] = make([]string, len(servers))
	copy(tm.siteServers[key], servers)
	if tm.debug {
		tm.logf("info", "[DNS-SERVERS] Site DNS servers set for %s (site=%s): %v", normalized, site, tm.siteServers[key])
	}
}

// LookupPlan returns DNS servers for a domain as (preferred, fallback).
// DNS selection is single-tier:
// - If domain DC servers exist, return all of them as preferred
// - Otherwise return OS/bootstrap DNS servers as preferred
// - fallback is always nil
func (tm *Tiers) LookupPlan(domain string) (preferred, fallback []string) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	normalized := NormalizeDomainKey(domain)
	matchDomain := tm.bestMatchDomain(normalized)
	if matchDomain == "" && tm.defaultDomain != "" {
		matchDomain = tm.defaultDomain
	}

	if matchDomain != "" {
		if domainServers, ok := tm.domainServers[matchDomain]; ok && len(domainServers) > 0 {
			preferred = make([]string, len(domainServers))
			copy(preferred, domainServers)

			if tm.debug {
				tm.logf("debug", "[DNS-LOOKUP] Plan for %s: preferred=%v (domain)", domain, preferred)
			}
			return
		}
	}

	preferred = make([]string, len(tm.osServers))
	copy(preferred, tm.osServers)
	if tm.debug {
		tm.logf("debug", "[DNS-LOOKUP] Plan for %s: preferred=%v (OS/bootstrap)", domain, preferred)
	}
	return
}

// LookupPlanWithReason returns (preferred, fallback) server lists for a domain, along with reason.
// DNS selection is single-tier and fallback is always nil.
func (tm *Tiers) LookupPlanWithReason(domain string) (preferred, fallback []string, reason *LookupPlanReason) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	reason = &LookupPlanReason{}
	normalized := NormalizeDomainKey(domain)
	matchDomain := tm.bestMatchDomain(normalized)
	if matchDomain == "" && tm.defaultDomain != "" {
		matchDomain = tm.defaultDomain
	}

	reason.MatchedDomain = matchDomain

	if matchDomain != "" {
		if domainServers, ok := tm.domainServers[matchDomain]; ok && len(domainServers) > 0 {
			preferred = make([]string, len(domainServers))
			copy(preferred, domainServers)

			reason.PreferredReason = "domain DCs"
			if tm.debug {
				tm.logf("debug", "[DNS-LOOKUP] Plan for %s: preferred=%v (domain)", domain, preferred)
			}
			return
		}
	}

	preferred = make([]string, len(tm.osServers))
	copy(preferred, tm.osServers)
	reason.PreferredReason = "OS/bootstrap servers"
	if tm.debug {
		tm.logf("debug", "[DNS-LOOKUP] Plan for %s: preferred=%v (OS/bootstrap)", domain, preferred)
	}
	return
}

// SetSitePreference configures site-first lookup for a domain.
func (tm *Tiers) SetSitePreference(domain, site string) error {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	normalized := NormalizeDomainKey(domain)
	tm.siteName[normalized] = site
	if tm.debug {
		tm.logf("info", "[DNS-LOOKUP] Site preference set for %s: %s", normalized, site)
	}
	return nil
}

// SetDefaultLookupDomain configures a default domain to use when no domain matches.
func (tm *Tiers) SetDefaultLookupDomain(domain string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	normalized := NormalizeDomainKey(domain)
	tm.defaultDomain = normalized
	if tm.debug && normalized != "" {
		tm.logf("info", "[DNS-LOOKUP] Default lookup domain set: %s", normalized)
	}
}

func (tm *Tiers) bestMatchDomain(name string) string {
	if name == "" {
		return ""
	}

	best := ""
	for domain := range tm.domainServers {
		if IsDomainMatch(name, domain) && len(domain) > len(best) {
			best = domain
		}
	}
	for domain := range tm.siteName {
		if IsDomainMatch(name, domain) && len(domain) > len(best) {
			best = domain
		}
	}
	for key := range tm.siteServers {
		parts := strings.SplitN(key, ":", 2)
		if len(parts) != 2 {
			continue
		}
		domain := parts[0]
		if IsDomainMatch(name, domain) && len(domain) > len(best) {
			best = domain
		}
	}
	return best
}

func NormalizeDomainKey(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}

func IsDomainMatch(name, domain string) bool {
	if name == "" || domain == "" {
		return false
	}
	if name == domain {
		return true
	}
	return strings.HasSuffix(name, "."+domain)
}

// RemoveServers removes the 'remove' list from the 'source' list.
func RemoveServers(source, remove []string) []string {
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

type LookupPlanReason struct{ PreferredReason, FallbackReason, MatchedDomain string }

func (tm *Tiers) logf(level, format string, args ...any) {
	if tm.log != nil {
		tm.log(level, format, args...)
	}
}
