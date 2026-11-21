// Package route manages endpoint membership, selection, and role-scoped health.
package route

import (
	"net/netip"
	"slices"
	"strings"
)

// Candidate describes a routing identity. Legacy callers use hostnames; the
// SDK uses host:port so distinct services never share transport evidence.
type Candidate struct {
	Key              string
	IPs              []netip.Addr
	Priority, Weight uint16
	LocalSite        bool
}

// ReplaceCandidates atomically replaces one role's authoritative membership.
// Other roles and their current health remain independent.
func (r *Router) ReplaceCandidates(role DCRole, candidates []Candidate) {
	r.mu.Lock()
	members := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		key := strings.ToLower(candidate.Key)
		members[key] = true
		if previous := r.entries[key]; previous != nil && !slices.Equal(previous.dc.IPs, candidate.IPs) {
			r.invalidateHealthLocked(key)
		}
		entry := r._ensureEntry(key)
		entry.dc.IPs = append([]netip.Addr(nil), candidate.IPs...)
		entry.dc.Roles |= role
		entry.localSite = candidate.LocalSite
		entry.seenAt = r.nowLocked()
		if entry.preferences == nil {
			entry.preferences = make(map[DCRole]srvPreference)
		}
		entry.preferences[role] = srvPreference{candidate.Priority, candidate.Weight}
	}
	r.retireCandidateMembershipLocked(role, members)
	r.reorderCandidatesLocked(candidates)
	r.mu.Unlock()
	r.publishTopology()
}

func (r *Router) retireCandidateMembershipLocked(role DCRole, members map[string]bool) {
	for key, entry := range r.entries {
		if members[key] || entry.dc.Roles&role == 0 {
			continue
		}
		entry.dc.Roles &^= role
		delete(entry.preferences, role)
		health := healthKey{key, role}
		if r.health[health] != nil {
			r.healthRevision++
			r.healthGeneration++
			r.healthRetired++
			delete(r.health, health)
		}
		if entry.dc.Roles == 0 {
			delete(r.entries, key)
		}
	}
}

func (r *Router) reorderCandidatesLocked(candidates []Candidate) {
	order := r.order[:0]
	seen := make(map[string]bool, len(r.entries))
	for _, key := range r.order {
		if r.entries[key] != nil {
			order = append(order, key)
			seen[key] = true
		}
	}
	for _, candidate := range candidates {
		key := strings.ToLower(candidate.Key)
		if !seen[key] {
			order = append(order, key)
			seen[key] = true
		}
	}
	r.order = order
}
