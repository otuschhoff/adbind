package route

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// DCRole represents different roles/capabilities a domain controller can fulfill
type DCRole uint32

// Domain controller role flags, which can be combined in a DCRole mask.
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
	IPs   []netip.Addr
	Roles DCRole
}

type dcEntry struct {
	dc          DC
	localSite   bool
	seenAt      time.Time
	preferences map[DCRole]srvPreference
}

type srvPreference struct{ priority, weight uint16 }

// Router ranks discovered candidates and tracks their attempt health.
type Router struct {
	mu                 sync.RWMutex
	entries            map[string]*dcEntry
	order              []string
	health             map[healthKey]*endpointHealth
	healthGeneration   uint64
	healthRevision     uint64
	protectionRevision uint64
	healthStopped      bool
	healthSweepAt      time.Time
	healthRetired      uint64
	healthExpired      uint64
	healthClock        func() time.Time
	healthJitter       func() float64
	srvDraw            func(int) int
}

// NewRouter creates an empty candidate router.
func NewRouter() *Router { return &Router{entries: make(map[string]*dcEntry)} }

// Close stops admitting health attempts.
func (r *Router) Close(context.Context) error {
	r.mu.Lock()
	r.healthStopped = true
	r.mu.Unlock()
	return nil
}

// HasRole reports whether any requested role is present.
func (dc *DC) HasRole(role DCRole) bool {
	return (dc.Roles & role) != 0
}

// GetAllDCsWithRole returns ranked candidates, or all candidates for role zero.
func (r *Router) GetAllDCsWithRole(role DCRole) []DC {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if role == 0 {
		return r.collect(func(*dcEntry) bool { return true })
	}
	result := r.collect(func(entry *dcEntry) bool { return entry.dc.HasRole(role) })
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

const (
	healthRankHealthy   = 0
	healthRankUnknown   = 1
	healthRankUnhealthy = 2
)

func roleHealthRank(state *endpointHealth) int {
	if state == nil || state.Status == HealthUnknown {
		return healthRankUnknown
	}
	if state.Status == HealthHealthy {
		return healthRankHealthy
	}
	return healthRankUnhealthy
}

func (r *Router) _ensureEntry(host string) *dcEntry {
	key := strings.ToLower(host)
	if entry, ok := r.entries[key]; ok {
		return entry
	}
	// Create new entry
	entry := &dcEntry{dc: DC{FQDN: host}}
	r.entries[key] = entry
	return entry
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
		snapshot := entry.dc
		snapshot.IPs = append([]netip.Addr(nil), snapshot.IPs...)
		result = append(result, snapshot)
	}
	return result
}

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
