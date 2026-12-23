package dcroute

import (
	"cmp"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
)

const (
	rankHealthy          = 0
	rankUnknown          = 1
	rankDegradedOrFailed = 2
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
	if r == nil {
		return []DC{}
	}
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
	if r == nil {
		return []DC{}
	}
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
	if r == nil {
		return DC{}, false
	}
	debugEnabled := r.debugLoggingEnabled()
	dcs := r.GetAllDCsWithRole(role)
	if len(dcs) > 0 {
		dc := dcs[0]
		if debugEnabled {
			siteLabel := "fallback (non-local-site)"
			r.mu.RLock()
			if entry := r.entries[strings.ToLower(dc.FQDN)]; entry != nil && entry.localSite {
				siteLabel = "local-site"
			}
			r.mu.RUnlock()
			r.logf("debug", "%s GetDCWithRole(%s): selected %s %s (%v)", r.logPrefix(), formatRoleSet(role), siteLabel, dc.FQDN, dc.IPs)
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
	if r == nil {
		return []DC{}
	}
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
	return r.rankAndOrderLocked(result, role)
}

// HostForRoleAddr resolves the normalized controller FQDN owning addr and role
// under a read lock without cloning topology slices, formatting IP strings, or
// running weighted SRV shuffling on per-packet hot paths.
func (r *Router) HostForRoleAddr(addr netip.Addr, role DCRole) (string, bool) {
	if r == nil || !addr.IsValid() {
		return "", false
	}
	addr = addr.Unmap()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, host := range r.order {
		if entry := r.entries[host]; entryMatchesAddrRole(entry, addr, role) {
			return host, true
		}
	}
	for host, entry := range r.entries {
		if entryMatchesAddrRole(entry, addr, role) {
			return host, true
		}
	}
	return "", false
}

func entryMatchesAddrRole(entry *dcEntry, addr netip.Addr, role DCRole) bool {
	if entry == nil || (role != 0 && !entry.dc.HasRole(role)) {
		return false
	}
	for _, ip := range entry.dc.IPs {
		if ip.Unmap() == addr {
			return true
		}
	}
	return false
}

type rankedCandidate struct {
	dc       DC
	rank     int
	status   HealthStatus
	local    bool
	priority uint16
	weight   uint16
}

func compareRankedCandidates(a, b rankedCandidate) int {
	if a.rank != b.rank {
		return cmp.Compare(a.rank, b.rank)
	}
	if a.local != b.local {
		if a.local {
			return -1
		}
		return 1
	}
	if a.priority != b.priority {
		return cmp.Compare(a.priority, b.priority)
	}
	return cmp.Compare(b.weight, a.weight)
}

func sameRankedGroup(a, b rankedCandidate) bool {
	return a.status == b.status && a.local == b.local && a.priority == b.priority
}

func (r *Router) rankAndOrderLocked(candidates []DC, role DCRole) []DC {
	ranked := make([]rankedCandidate, len(candidates))
	for i, dc := range candidates {
		host := strings.ToLower(dc.FQDN)
		state := r.health[healthKey{host, role}]
		status := HealthUnknown
		if state != nil {
			status = state.Status
		}
		local, pref := r.rolePreferenceLocked(host, role)
		ranked[i] = rankedCandidate{
			dc:       dc,
			rank:     roleHealthRank(state),
			status:   status,
			local:    local,
			priority: pref.priority,
			weight:   pref.weight,
		}
	}
	slices.SortStableFunc(ranked, compareRankedCandidates)

	ordered := make([]DC, 0, len(ranked))
	for start := 0; start < len(ranked); {
		end := start + 1
		for end < len(ranked) && sameRankedGroup(ranked[end], ranked[start]) {
			end++
		}
		group := slices.Clone(ranked[start:end])
		for len(group) > 0 {
			selected := r.drawRankedIndex(group)
			ordered = append(ordered, group[selected].dc)
			group = append(group[:selected], group[selected+1:]...)
		}
		start = end
	}
	return ordered
}

func roleHealthRank(state *endpointHealth) int {
	if state == nil || state.Status == HealthUnknown {
		return rankUnknown
	}
	if state.Status == HealthHealthy {
		return rankHealthy
	}
	return rankDegradedOrFailed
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
		slices.Sort(ordered)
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
	slices.SortStableFunc(ordered, func(a, b *net.SRV) int {
		if a.Priority != b.Priority {
			return cmp.Compare(a.Priority, b.Priority)
		}
		if a.Weight != b.Weight {
			return cmp.Compare(b.Weight, a.Weight)
		}
		return cmp.Compare(a.Target, b.Target)
	})
	return ordered
}

// OnTopology subscribes to future topology updates and returns an unsubscribe function.

func (r *Router) rolePreferenceLocked(host string, role DCRole) (bool, srvPreference) {
	if entry := r.entries[host]; entry != nil {
		return entry.localSite, entry.preferences[role]
	}
	return false, srvPreference{}
}

func (r *Router) drawRankedIndex(group []rankedCandidate) int {
	total := 0
	for _, item := range group {
		total += int(item.weight)
	}
	if total <= 0 {
		return 0
	}
	draw := rand.IntN(total) // #nosec G404 -- randomizes SRV load distribution, not a security decision.
	if r.srvDraw != nil {
		draw = r.srvDraw(total)
	}
	for index, item := range group {
		draw -= int(item.weight)
		if draw < 0 {
			return index
		}
	}
	return 0
}
