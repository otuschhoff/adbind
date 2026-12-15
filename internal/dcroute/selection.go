package dcroute

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// GetLocalSiteDc returns a healthy domain controller in the local site.
func (r *Router) GetLocalSiteDc() (DC, bool) {
	return r.GetLocalSiteDcWithRole(0) // 0 = no role filter
}

// GetLocalSiteDcWithRole returns one local-site DC with a specific capability.
// If role is 0, no filtering is applied. Otherwise, the DC must have the specified role.
func (r *Router) GetLocalSiteDcWithRole(role DCRole) (DC, bool) {
	debugEnabled := r.debugLoggingEnabled()
	for _, dc := range r.GetAllLocalSiteDcs() {
		// If role filter is set, check if DC has the role
		if role != 0 && !dc.HasRole(role) {
			if debugEnabled {
				r.logf("debug", "%s GetLocalSiteDcWithRole: DC %s lacks required role %s (has %s)", r.logPrefix(), dc.FQDN, formatRoleSet(role), formatRoleSet(dc.Roles))
			}
			continue
		}
		if debugEnabled {
			r.logf("debug", "%s GetLocalSiteDcWithRole(%s): selected %s (%v)", r.logPrefix(), formatRoleSet(role), dc.FQDN, dc.IPs)
		}
		return dc, true
	}
	if debugEnabled {
		r.logf("debug", "%s GetLocalSiteDcWithRole(%s): no local-site DCs available", r.logPrefix(), formatRoleSet(role))
	}
	return DC{}, false
}

// GetAllLocalSiteDcs returns all local-site DCs.
func (r *Router) GetAllLocalSiteDcs() []DC {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.collect(func(entry *dcEntry) bool { return entry.localSite })
}

// GetNonLocalSiteDc returns one non-local-site DC if available.
func (r *Router) GetNonLocalSiteDc() (DC, bool) {
	for _, dc := range r.GetAllNonLocalSiteDcs() {
		return dc, true
	}
	return DC{}, false
}

// GetAllNonLocalSiteDcs returns all non-local-site DCs.
func (r *Router) GetAllNonLocalSiteDcs() []DC {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.collect(func(entry *dcEntry) bool { return !entry.localSite })
}

// GetDC returns a local-site DC if available, otherwise any DC.
func (r *Router) GetDC() (DC, bool) {
	return r.GetDCWithRole(0) // 0 = no role filter
}

// GetDCWithRole returns a DC with a specific capability.
// If role is 0, no filtering is applied. Otherwise, the DC must have the specified role.
// Prefers a local-site DC if it has the role, otherwise returns any available DC with the role.
func (r *Router) GetDCWithRole(role DCRole) (DC, bool) {
	debugEnabled := r.debugLoggingEnabled()
	dcs := r.GetAllDCsWithRole(role)
	if len(dcs) > 0 {
		dc := dcs[0]
		if debugEnabled {
			r.logf("debug", "%s GetDCWithRole(%s): selected fallback (non-local-site) %s (%v)", r.logPrefix(), formatRoleSet(role), dc.FQDN, dc.IPs)
		}
		return dc, true
	}
	if debugEnabled {
		r.logf("debug", "%s GetDCWithRole(%s): no DCs available", r.logPrefix(), formatRoleSet(role))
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
		return r.collect(func(*dcEntry) bool { return true })
	}
	result := r.collect(func(entry *dcEntry) bool {
		if !entry.dc.HasRole(role) {
			if r.debug {
				r.logf("debug", "%s GetAllDCsWithRole: filtering out DC %s (lacks role %s, has %s)", r.logPrefix(), entry.dc.FQDN, formatRoleSet(role), formatRoleSet(entry.dc.Roles))
			}
			return false
		}
		return true
	})
	sort.SliceStable(result, func(first, second int) bool {
		return r.roleCandidateLessLocked(result[first], result[second], role)
	})
	return r.weightedOrderLocked(result, role)
}

func (r *Router) roleCandidateLessLocked(first, second DC, role DCRole) bool {
	firstHost, secondHost := strings.ToLower(first.FQDN), strings.ToLower(second.FQDN)
	firstRank := roleHealthRank(r.health[healthKey{firstHost, role}])
	secondRank := roleHealthRank(r.health[healthKey{secondHost, role}])
	if firstRank != secondRank {
		return firstRank < secondRank
	}
	firstLocal, firstPref := r.rolePreferenceLocked(firstHost, role)
	secondLocal, secondPref := r.rolePreferenceLocked(secondHost, role)
	if firstLocal != secondLocal {
		return firstLocal
	}
	if firstPref.priority != secondPref.priority {
		return firstPref.priority < secondPref.priority
	}
	return firstPref.weight > secondPref.weight
}

func roleHealthRank(state *endpointHealth) int {
	if state == nil || state.Status == HealthUnknown {
		return 1
	}
	if state.Status == HealthHealthy {
		return 0
	}
	return 2
}

// testDNSCapability checks if a DC can act as a DNS server by:
// 1. Performing a direct DNS query to the DC's IP
// 2. Comparing with results from the DNS service singleton
// 3. Marking the DC as DNS-capable if results match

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
		snapshot := entry.dc
		snapshot.IPs = append([]netip.Addr(nil), snapshot.IPs...)
		result = append(result, snapshot)
	}
	return result
}

func orderSRV(addrs []*net.SRV) []*net.SRV {
	ordered := make([]*net.SRV, 0, len(addrs))
	for _, record := range addrs {
		if record != nil && strings.TrimSuffix(record.Target, ".") != "" {
			ordered = append(ordered, record)
		}
	}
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

// OnTopology subscribes to future topology updates and returns an unsubscribe function.

func (r *Router) weightedOrderLocked(candidates []DC, role DCRole) []DC {
	groupKey := func(dc DC) string {
		host := strings.ToLower(dc.FQDN)
		local, preference := r.rolePreferenceLocked(host, role)
		status := HealthUnknown
		if state := r.health[healthKey{host, role}]; state != nil {
			status = state.Status
		}
		return fmt.Sprintf("%s|%t|%d", status, local, preference.priority)
	}
	ordered := make([]DC, 0, len(candidates))
	for start := 0; start < len(candidates); {
		end := start + 1
		for end < len(candidates) && groupKey(candidates[end]) == groupKey(candidates[start]) {
			end++
		}
		group := append([]DC(nil), candidates[start:end]...)
		for len(group) > 0 {
			selected := r.drawSRVIndexLocked(group, role)
			ordered = append(ordered, group[selected])
			group = append(group[:selected], group[selected+1:]...)
		}
		start = end
	}
	return ordered
}

func (r *Router) rolePreferenceLocked(host string, role DCRole) (bool, srvPreference) {
	if entry := r.entries[host]; entry != nil {
		return entry.localSite, entry.preferences[role]
	}
	return false, srvPreference{}
}

func (r *Router) drawSRVIndexLocked(group []DC, role DCRole) int {
	total := 0
	for _, dc := range group {
		_, preference := r.rolePreferenceLocked(strings.ToLower(dc.FQDN), role)
		total += int(preference.weight)
	}
	if total <= 0 {
		return 0
	}
	draw := rand.IntN(total) // #nosec G404 -- randomizes SRV load distribution, not a security decision.
	if r.srvDraw != nil {
		draw = r.srvDraw(total)
	}
	for index, dc := range group {
		_, preference := r.rolePreferenceLocked(strings.ToLower(dc.FQDN), role)
		draw -= int(preference.weight)
		if draw < 0 {
			return index
		}
	}
	return 0
}
