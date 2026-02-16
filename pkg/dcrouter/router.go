package dcrouter

import (
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// DCRole represents different roles/capabilities a domain controller can fulfill
type DCRole uint32

const (
	DCRoleLDAP     DCRole = 1 << iota // LDAP directory service
	DCRoleKRB                         // Kerberos KDC
	DCRoleDNS                         // DNS server
	DCRoleNTP                         // NTP server
	DCRoleReadOnly                    // Read-only domain controller
	DCRoleFSMO                        // Flexible Single Master Operation holder
)

// DC represents a domain controller endpoint.
type DC struct {
	FQDN  string
	IPs   []string
	Roles DCRole
}

type dcEntry struct {
	dc        DC
	preferred bool
	roles     DCRole // Track roles for this entry
}

// Router maintains domain controller state and preference ordering.
type Router struct {
	mu            sync.RWMutex
	entries       map[string]*dcEntry
	order         []string
	preferredSite string
	debug         bool
}

// NewRouter creates a new DC router.
func NewRouter() *Router {
	return &Router{
		entries: make(map[string]*dcEntry),
	}
}

// SetDebug enables or disables debug logging for this router.
func (r *Router) SetDebug(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.debug = enabled
	if enabled {
		logging.Infof("[DCROUTER] Debug logging enabled for router")
	}
}

// markDCRole adds a role to a DC in the router.
func (r *Router) markDCRole(host string, role DCRole) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := strings.ToLower(host)
	entry, ok := r.entries[key]
	if !ok {
		entry = &dcEntry{dc: DC{FQDN: host, Roles: role}}
		r.entries[key] = entry
	} else {
		entry.dc.Roles |= role
	}
	if r.debug {
		logging.Debugf("[DCROUTER] Marked DC %s with role: 0x%x (all roles: 0x%x)", host, role, entry.dc.Roles)
	}
}

// HasRole checks if a DC has a specific role.
func (dc *DC) HasRole(role DCRole) bool {
	return (dc.Roles & role) != 0
}

// SetPreferredSite records the local site name.
func (r *Router) SetPreferredSite(site string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	oldSite := r.preferredSite
	r.preferredSite = strings.ToLower(site)
	if r.debug {
		logging.Infof("[DCROUTER] Preferred site changed: %s -> %s", oldSite, r.preferredSite)
	}
}

// UpdateDomainSRV updates the router with SRV results for all DCs.
func (r *Router) UpdateDomainSRV(addrs []*net.SRV, resolve func(host string) ([]string, error)) {
	ordered := orderSRV(addrs)
	entries := make([]string, 0, len(ordered))
	for _, addr := range ordered {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		ips, _ := resolve(host)
		r.upsert(host, ips)
		entries = append(entries, strings.ToLower(host))
	}
	if len(entries) == 0 {
		return
	}
	seen := make(map[string]struct{})
	unique := make([]string, 0, len(entries))
	for _, host := range entries {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}
	r.mu.Lock()
	oldOrder := r.order
	r.order = unique
	r.mu.Unlock()

	if r.debug {
		logging.Infof("[DCROUTER] UpdateDomainSRV: configured %d DCs: %v", len(unique), unique)
		if len(oldOrder) > 0 && len(oldOrder) != len(unique) {
			logging.Infof("[DCROUTER] DC set changed: was %d DCs, now %d DCs", len(oldOrder), len(unique))
		}
	}
}

// UpdateSiteSRV updates the router with SRV results for the preferred site.
func (r *Router) UpdateSiteSRV(site string, addrs []*net.SRV) {
	ordered := orderSRV(addrs)
	for _, addr := range ordered {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		ips, _ := ResolveDCIPs(host)
		r.upsertPreferred(host, ips)
	}
	r.SetPreferredSite(site)
}

// GetPreferredDC returns one preferred DC if available.
func (r *Router) GetPreferredDC() (DC, bool) {
	return r.GetPreferredDCWithRole(0) // 0 = no role filter
}

// GetPreferredDCWithRole returns one preferred DC with a specific capability.
// If role is 0, no filtering is applied. Otherwise, the DC must have the specified role.
func (r *Router) GetPreferredDCWithRole(role DCRole) (DC, bool) {
	for _, dc := range r.GetAllPreferredDCs() {
		// If role filter is set, check if DC has the role
		if role != 0 && !dc.HasRole(role) {
			if r.debug {
				logging.Debugf("[DCROUTER] GetPreferredDCWithRole: DC %s lacks required role 0x%x (has 0x%x)", dc.FQDN, role, dc.Roles)
			}
			continue
		}
		if r.debug {
			logging.Debugf("[DCROUTER] GetPreferredDCWithRole(0x%x): selected %s (%v)", role, dc.FQDN, dc.IPs)
		}
		return dc, true
	}
	if r.debug {
		logging.Debugf("[DCROUTER] GetPreferredDCWithRole(0x%x): no preferred DCs available", role)
	}
	return DC{}, false
}

// GetAllPreferredDCs returns all preferred DCs.
func (r *Router) GetAllPreferredDCs() []DC {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.collect(func(entry *dcEntry) bool { return entry.preferred })
}

// GetOtherDC returns one non-preferred DC if available.
func (r *Router) GetOtherDC() (DC, bool) {
	for _, dc := range r.GetAllOtherDCs() {
		return dc, true
	}
	return DC{}, false
}

// GetAllOtherDCs returns all non-preferred DCs.
func (r *Router) GetAllOtherDCs() []DC {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.collect(func(entry *dcEntry) bool { return !entry.preferred })
}

// GetDC returns a preferred DC if available, otherwise any DC.
func (r *Router) GetDC() (DC, bool) {
	return r.GetDCWithRole(0) // 0 = no role filter
}

// GetDCWithRole returns a DC with a specific capability.
// If role is 0, no filtering is applied. Otherwise, the DC must have the specified role.
// Prefers the preferred DC if it has the role, otherwise returns any available DC with the role.
func (r *Router) GetDCWithRole(role DCRole) (DC, bool) {
	if dc, ok := r.GetPreferredDCWithRole(role); ok {
		return dc, true
	}
	for _, dc := range r.GetAllDCsWithRole(role) {
		if r.debug {
			logging.Debugf("[DCROUTER] GetDCWithRole(0x%x): selected fallback (non-preferred) %s (%v)", role, dc.FQDN, dc.IPs)
		}
		return dc, true
	}
	if r.debug {
		logging.Debugf("[DCROUTER] GetDCWithRole(0x%x): no DCs available", role)
	}
	return DC{}, false
}

// GetAllDCs returns all DCs.
func (r *Router) GetAllDCs() []DC {
	return r.GetAllDCsWithRole(0) // 0 = no role filter
}

// GetAllDCsWithRole returns all DCs with a specific capability.
// If role is 0, no filtering is applied. Otherwise, only DCs with the role are returned.
func (r *Router) GetAllDCsWithRole(role DCRole) []DC {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if role == 0 {
		return r.collect(func(entry *dcEntry) bool { return true })
	}
	return r.collect(func(entry *dcEntry) bool {
		if !entry.dc.HasRole(role) {
			if r.debug {
				logging.Debugf("[DCROUTER] GetAllDCsWithRole: filtering out DC %s (lacks role 0x%x, has 0x%x)", entry.dc.FQDN, role, entry.dc.Roles)
			}
			return false
		}
		return true
	})
}

func (r *Router) upsert(host string, ips []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := strings.ToLower(host)
	entry, ok := r.entries[key]
	if !ok {
		entry = &dcEntry{dc: DC{FQDN: host}}
		r.entries[key] = entry
	}
	if len(ips) > 0 {
		entry.dc.IPs = ips
	}
}

func (r *Router) upsertPreferred(host string, ips []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := strings.ToLower(host)
	entry, ok := r.entries[key]
	if !ok {
		entry = &dcEntry{dc: DC{FQDN: host}}
		r.entries[key] = entry
	}
	entry.preferred = true
	if len(ips) > 0 {
		entry.dc.IPs = ips
	}
}

func (r *Router) collect(include func(*dcEntry) bool) []DC {
	result := make([]DC, 0, len(r.entries))
	ordered := r.order
	if len(ordered) == 0 {
		ordered = make([]string, 0, len(r.entries))
		for host := range r.entries {
			ordered = append(ordered, host)
		}
		sort.Strings(ordered)
	}
	for _, host := range ordered {
		entry, ok := r.entries[host]
		if !ok || !include(entry) {
			continue
		}
		result = append(result, entry.dc)
	}
	return result
}

func orderSRV(addrs []*net.SRV) []*net.SRV {
	ordered := append([]*net.SRV(nil), addrs...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Priority != ordered[j].Priority {
			return ordered[i].Priority < ordered[j].Priority
		}
		if ordered[i].Weight != ordered[j].Weight {
			return ordered[i].Weight > ordered[j].Weight
		}
		return ordered[i].Target < ordered[j].Target
	})
	return ordered
}
