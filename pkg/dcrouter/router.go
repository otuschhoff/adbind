package dcrouter

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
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

func roleName(role DCRole) string {
	switch role {
	case DCRoleLDAP:
		return "LDAP"
	case DCRoleKRB:
		return "KRB"
	case DCRoleDNS:
		return "DNS"
	case DCRoleNTP:
		return "NTP"
	case DCRoleReadOnly:
		return "ReadOnly"
	case DCRoleFSMO:
		return "FSMO"
	default:
		return "Unknown"
	}
}

func formatRoleSet(roles DCRole) string {
	if roles == 0 {
		return "None"
	}

	namedRoles := make([]string, 0, 6)
	orderedRoles := []DCRole{DCRoleLDAP, DCRoleKRB, DCRoleDNS, DCRoleNTP, DCRoleReadOnly, DCRoleFSMO}
	for _, role := range orderedRoles {
		if (roles & role) != 0 {
			namedRoles = append(namedRoles, roleName(role))
		}
	}

	return strings.Join(namedRoles, ",")
}

// Lifecycle callbacks receive owned snapshots and may reenter the router.
// Registration changes do not cancel notifications already snapshotted.
// Add/role-add callbacks run asynchronously; removal observers run inline.
type OnDcAdd func(host string, dc *DC)
type OnDcRemove func(host string, dc *DC)
type OnDcRoleAddLDAP func(host string, dc *DC)
type OnDcRoleRemoveLDAP func(host string, dc *DC)
type OnDcRoleAddKRB func(host string, dc *DC)
type OnDcRoleRemoveKRB func(host string, dc *DC)
type OnDcRoleAddDNS func(host string, dc *DC)
type OnDcRoleRemoveDNS func(host string, dc *DC)

// DC represents a domain controller endpoint.
type DC struct {
	FQDN  string
	IPs   []netip.Addr
	Roles DCRole
}

func (dc DC) clone() *DC {
	dc.IPs = append([]netip.Addr(nil), dc.IPs...)
	return &dc
}

type TopologySnapshot struct {
	Generation uint64
	DCs        []DC
}

type dcEntry struct {
	dc          DC
	localSite   bool
	seenAt      time.Time
	preferences map[DCRole]srvPreference
}

type srvPreference struct{ priority, weight uint16 }

// Router maintains domain controller state and preference ordering.
type Router struct {
	mu                  sync.RWMutex
	entries             map[string]*dcEntry
	order               []string
	domain              string // Immutable after publication.
	localSiteName       string
	debug               bool
	nextWatcherID       uint64
	health              map[healthKey]*endpointHealth
	healthGeneration    uint64
	healthRevision      uint64
	protectionRevision  uint64
	healthStopped       bool
	healthSweepAt       time.Time
	healthRetired       uint64
	healthExpired       uint64
	healthClock         func() time.Time
	healthJitter        func() float64
	healthHooks         map[uint64]func(HealthSnapshot)
	discoveryFlights    netutil.Flights
	discoveryNext       time.Time
	discoveryErr        error
	topologyHooks       map[uint64]func(TopologySnapshot)
	topologyGeneration  uint64
	domainAuthoritative bool
	srvDraw             func(int) int
	domainHosts         map[string]bool

	// Lifecycle event callbacks
	onDcAdd            OnDcAdd
	onDcRemove         OnDcRemove
	onDcRoleAddLDAP    OnDcRoleAddLDAP
	onDcRoleAddLDAPSub map[uint64]OnDcRoleAddLDAP
	onDcRoleRemoveLDAP OnDcRoleRemoveLDAP
	onDcRoleAddKRB     OnDcRoleAddKRB
	onDcRoleAddKRBSub  map[uint64]OnDcRoleAddKRB
	onDcRoleRemoveKRB  OnDcRoleRemoveKRB
	onDcRoleAddDNS     OnDcRoleAddDNS
	onDcRoleRemoveDNS  OnDcRoleRemoveDNS
}

func (r *Router) logPrefix() string {
	return domainLogPrefix(r.domain)
}

// NewRouter creates a new DC router.
func NewRouter() *Router {
	return &Router{
		entries:            make(map[string]*dcEntry),
		onDcRoleAddLDAPSub: make(map[uint64]OnDcRoleAddLDAP),
		onDcRoleAddKRBSub:  make(map[uint64]OnDcRoleAddKRB),
	}
}

func (r *Router) Fork() *Router {
	r.mu.RLock()
	defer r.mu.RUnlock()
	copy := NewRouter()
	copy.domain, copy.localSiteName, copy.debug = r.domain, r.localSiteName, r.debug
	copy.order = append([]string(nil), r.order...)
	copy.topologyGeneration, copy.domainAuthoritative = r.topologyGeneration, r.domainAuthoritative
	copy.domainHosts = make(map[string]bool, len(r.domainHosts))
	for host, known := range r.domainHosts {
		copy.domainHosts[host] = known
	}

	for host, entry := range r.entries {
		cloned := *entry
		cloned.dc.IPs = append([]netip.Addr(nil), entry.dc.IPs...)
		cloned.preferences = make(map[DCRole]srvPreference, len(entry.preferences))
		for role, preference := range entry.preferences {
			cloned.preferences[role] = preference
		}
		copy.entries[host] = &cloned
	}
	return copy
}

// SeedProtectedLDAP pins metadata already verified by the generation's
// protected LDAP probe. Unlike discovery it performs no network probing.
func (r *Router) SeedProtectedLDAP(dc DC) {
	r.mu.Lock()
	entry := r._ensureEntry(strings.ToLower(strings.TrimSuffix(dc.FQDN, ".")))
	entry.dc.IPs = append([]netip.Addr(nil), dc.IPs...)
	entry.dc.Roles |= DCRoleLDAP
	r.mu.Unlock()
	r.publishTopology()
}

func (r *Router) RoutingIdentity() any {
	r.mu.RLock()
	defer r.mu.RUnlock()
	type preference struct {
		Priority uint16
		Weight   uint16
	}
	type endpoint struct {
		DC          DC
		LocalSite   bool
		Preferences map[DCRole]preference
	}
	entries := make([]endpoint, 0, len(r.entries))
	for _, dc := range r.collect(func(*dcEntry) bool { return true }) {
		entry := r.entries[strings.ToLower(dc.FQDN)]
		policies := make(map[DCRole]preference, len(entry.preferences))
		for role, policy := range entry.preferences {
			policies[role] = preference{policy.priority, policy.weight}
		}
		entries = append(entries, endpoint{DC: dc, LocalSite: entry.localSite, Preferences: policies})
	}
	sort.Slice(entries, func(left, right int) bool { return entries[left].DC.FQDN < entries[right].DC.FQDN })
	return struct {
		Domain  string
		Site    string
		Entries []endpoint
	}{r.domain, r.localSiteName, entries}
}

// SetDebug enables or disables debug logging for this router.
func (r *Router) SetDebug(enabled bool) {
	r.mu.Lock()
	r.debug = enabled
	r.mu.Unlock()
	if enabled {
		logging.Infof("%s Debug logging enabled for router", r.logPrefix())
	}
}

func (r *Router) debugLoggingEnabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.debug
}

// Event callback registration methods

func (r *Router) SetOnDcAdd(cb OnDcAdd) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcAdd = cb
}

func (r *Router) SetOnDcRemove(cb OnDcRemove) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRemove = cb
}

func (r *Router) SetOnDcRoleAddLDAP(cb OnDcRoleAddLDAP) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleAddLDAP = cb
}

// AddOnDcRoleAddLDAP registers an additional LDAP-role-added listener without replacing the primary callback.
// Returns an unsubscribe function to remove the listener.
func (r *Router) AddOnDcRoleAddLDAP(cb OnDcRoleAddLDAP) func() {
	if cb == nil {
		return func() {}
	}

	r.mu.Lock()
	if r.onDcRoleAddLDAPSub == nil {
		r.onDcRoleAddLDAPSub = make(map[uint64]OnDcRoleAddLDAP)
	}
	r.nextWatcherID++
	id := r.nextWatcherID
	r.onDcRoleAddLDAPSub[id] = cb
	r.mu.Unlock()

	return func() {
		r.mu.Lock()
		delete(r.onDcRoleAddLDAPSub, id)
		r.mu.Unlock()
	}
}

// AddOnDcRoleAddKRB registers an additional KRB-role-added listener without replacing the primary callback.
// Returns an unsubscribe function to remove the listener.
func (r *Router) AddOnDcRoleAddKRB(cb OnDcRoleAddKRB) func() {
	if cb == nil {
		return func() {}
	}

	r.mu.Lock()
	if r.onDcRoleAddKRBSub == nil {
		r.onDcRoleAddKRBSub = make(map[uint64]OnDcRoleAddKRB)
	}
	r.nextWatcherID++
	id := r.nextWatcherID
	r.onDcRoleAddKRBSub[id] = cb
	r.mu.Unlock()

	return func() {
		r.mu.Lock()
		delete(r.onDcRoleAddKRBSub, id)
		r.mu.Unlock()
	}
}

func (r *Router) SetOnDcRoleRemoveLDAP(cb OnDcRoleRemoveLDAP) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleRemoveLDAP = cb
}

func (r *Router) SetOnDcRoleAddKRB(cb OnDcRoleAddKRB) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleAddKRB = cb
}

func (r *Router) SetOnDcRoleRemoveKRB(cb OnDcRoleRemoveKRB) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleRemoveKRB = cb
}

func (r *Router) SetOnDcRoleAddDNS(cb OnDcRoleAddDNS) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleAddDNS = cb
}

func (r *Router) SetOnDcRoleRemoveDNS(cb OnDcRoleRemoveDNS) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleRemoveDNS = cb
}

// markDCRole adds a role to a DC in the router.
func (r *Router) markDCRole(host string, role DCRole) {
	r.mu.Lock()
	entry := r._ensureEntry(host)
	isNewDC := len(entry.dc.IPs) == 0 && !entry.localSite
	if isNewDC && r.debug {
		logging.Debugf("%s Added new DC (role marking): %s (role: %s)", r.logPrefix(), host, formatRoleSet(role))
	}

	// Detect which role(s) were newly added
	oldRoles := entry.dc.Roles
	newRoles := oldRoles | role

	// Only update if roles changed
	roleChanged := oldRoles != newRoles
	if roleChanged {
		entry.dc.Roles = newRoles
	}

	// Make a copy for callback firing
	dcCopy := entry.dc.clone()
	debugEnabled := r.debug
	primaryOnDcRoleAddLDAP := r.onDcRoleAddLDAP
	primaryOnDcRoleAddKRB := r.onDcRoleAddKRB
	primaryOnDcRoleAddDNS := r.onDcRoleAddDNS
	ldapSubs := make([]OnDcRoleAddLDAP, 0, len(r.onDcRoleAddLDAPSub))
	for _, cb := range r.onDcRoleAddLDAPSub {
		if cb != nil {
			ldapSubs = append(ldapSubs, cb)
		}
	}
	krbSubs := make([]OnDcRoleAddKRB, 0, len(r.onDcRoleAddKRBSub))
	for _, cb := range r.onDcRoleAddKRBSub {
		if cb != nil {
			krbSubs = append(krbSubs, cb)
		}
	}
	r.mu.Unlock()

	if debugEnabled {
		if roleChanged {
			logging.Debugf("%s Marked DC %s with role: %s (all roles: %s)", r.logPrefix(), host, formatRoleSet(role), formatRoleSet(dcCopy.Roles))
		} else {
			logging.Debugf("%s DC %s already has role: %s (all roles: %s)", r.logPrefix(), host, formatRoleSet(role), formatRoleSet(dcCopy.Roles))
			if (role & DCRoleKRB) != 0 {
				logging.Debugf("%s Backtrace for duplicate KRB role mark on %s:\n%s", r.logPrefix(), host, strings.TrimSpace(string(debug.Stack())))
			}
		}
	}

	// Fire callbacks for roles that were newly added
	if roleChanged {
		PersistStateToPersistStore()
		r.publishTopology()
		// Check which new roles were added
		if (role&DCRoleLDAP) != 0 && (oldRoles&DCRoleLDAP) == 0 {
			if primaryOnDcRoleAddLDAP != nil {
				go primaryOnDcRoleAddLDAP(host, dcCopy.clone())
			}
			for _, cb := range ldapSubs {
				go cb(host, dcCopy.clone())
			}
		}
		if (role&DCRoleKRB) != 0 && (oldRoles&DCRoleKRB) == 0 {
			if primaryOnDcRoleAddKRB != nil {
				go primaryOnDcRoleAddKRB(host, dcCopy.clone())
			}
			for _, cb := range krbSubs {
				go cb(host, dcCopy.clone())
			}
		}
		if (role&DCRoleDNS) != 0 && (oldRoles&DCRoleDNS) == 0 {
			if primaryOnDcRoleAddDNS != nil {
				go primaryOnDcRoleAddDNS(host, dcCopy.clone())
			}
		}
	}
}

// HasRole checks if a DC has a specific role.
func (dc *DC) HasRole(role DCRole) bool {
	return (dc.Roles & role) != 0
}

// SetLocalSite records the local site name.
func (r *Router) SetLocalSite(site string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	oldSite := r.localSiteName
	r.localSiteName = strings.ToLower(site)
	if r.debug {
		logging.Infof("%s Local site changed: %s -> %s", r.logPrefix(), oldSite, r.localSiteName)
	}
}

// UpdateDomainSRV updates the router with SRV results for all DCs.
func (r *Router) UpdateDomainSRV(addrs []*net.SRV, resolve func(host string) ([]string, error)) {
	ordered := orderSRV(addrs)
	hosts := make([]string, 0, len(ordered))
	for _, addr := range ordered {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return
	}

	resolvedByHost := resolveHostsParallel(hosts, resolve)

	entries := make([]string, 0, len(hosts))
	for _, host := range hosts {
		ips := resolvedByHost[strings.ToLower(host)]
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
	removed := make([]DC, 0)
	members := make(map[string]bool, len(unique))
	for _, host := range unique {
		members[host] = true
		r.entries[host].seenAt = r.nowLocked()
	}
	priorHosts := r.domainHosts
	if !r.domainAuthoritative {
		priorHosts = make(map[string]bool, len(r.entries))
		for host := range r.entries {
			priorHosts[host] = true
		}
	}
	for host := range priorHosts {
		if !members[host] {
			if entry := r.entries[host]; entry != nil {
				removed = append(removed, *entry.dc.clone())
			}
			delete(r.entries, host)
		}
	}
	r.retireHealthLocked(removed)
	r.domainHosts = members
	r.domainAuthoritative = true
	for _, record := range ordered {
		host := strings.ToLower(strings.TrimSuffix(record.Target, "."))
		if entry := r.entries[host]; entry != nil {
			if entry.preferences == nil {
				entry.preferences = make(map[DCRole]srvPreference)
			}
			entry.preferences[DCRoleLDAP] = srvPreference{record.Priority, record.Weight}
		}
	}
	onRemove := r.onDcRemove
	debugEnabled := r.debug
	r.mu.Unlock()
	if onRemove != nil {
		for _, dc := range removed {
			snapshot := dc
			onRemove(snapshot.FQDN, &snapshot)
		}
	}
	r.publishTopology()
	PersistStateToPersistStore()

	if debugEnabled {
		logging.Infof("%s UpdateDomainSRV: configured %d DCs: %v", r.logPrefix(), len(unique), unique)
		if len(oldOrder) > 0 && len(oldOrder) != len(unique) {
			logging.Infof("%s DC set changed: was %d DCs, now %d DCs", r.logPrefix(), len(oldOrder), len(unique))
		}
	}
}

// UpdateSiteSRV updates the router with SRV results for the local site.
func (r *Router) UpdateSiteSRV(site string, addrs []*net.SRV) {
	r.updateSiteSRV(site, addrs, ResolveDCIPs)
}

func (r *Router) updateSiteSRV(site string, addrs []*net.SRV, resolve func(string) ([]string, error)) {
	ordered := orderSRV(addrs)
	hosts := make([]string, 0, len(ordered))
	for _, addr := range ordered {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		hosts = append(hosts, host)
	}

	resolvedByHost := resolveHostsParallel(hosts, resolve)
	for _, host := range hosts {
		ips := resolvedByHost[strings.ToLower(host)]
		r.upsertLocalSite(host, ips)
	}
	r.SetLocalSite(site)
	PersistStateToPersistStore()
}

func resolveHostsParallel(hosts []string, resolve func(host string) ([]string, error)) map[string][]string {
	if len(hosts) == 0 {
		return map[string][]string{}
	}

	uniqueHosts := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		key := strings.ToLower(host)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		uniqueHosts = append(uniqueHosts, host)
	}

	resolvedByHost := make(map[string][]string, len(uniqueHosts))
	var mu sync.Mutex
	var wg sync.WaitGroup

	concurrency := 8
	if len(uniqueHosts) < concurrency {
		concurrency = len(uniqueHosts)
	}
	if concurrency < 1 {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)

	for _, host := range uniqueHosts {
		host := host
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			ips, _ := resolve(host)
			<-sem

			mu.Lock()
			resolvedByHost[strings.ToLower(host)] = ips
			mu.Unlock()
		}()
	}

	wg.Wait()
	return resolvedByHost
}

// GetLocalSiteDc returns one local-site DC if available.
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
				logging.Debugf("%s GetLocalSiteDcWithRole: DC %s lacks required role %s (has %s)", r.logPrefix(), dc.FQDN, formatRoleSet(role), formatRoleSet(dc.Roles))
			}
			continue
		}
		if debugEnabled {
			logging.Debugf("%s GetLocalSiteDcWithRole(%s): selected %s (%v)", r.logPrefix(), formatRoleSet(role), dc.FQDN, dc.IPs)
		}
		return dc, true
	}
	if debugEnabled {
		logging.Debugf("%s GetLocalSiteDcWithRole(%s): no local-site DCs available", r.logPrefix(), formatRoleSet(role))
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
			logging.Debugf("%s GetDCWithRole(%s): selected fallback (non-local-site) %s (%v)", r.logPrefix(), formatRoleSet(role), dc.FQDN, dc.IPs)
		}
		return dc, true
	}
	if debugEnabled {
		logging.Debugf("%s GetDCWithRole(%s): no DCs available", r.logPrefix(), formatRoleSet(role))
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
	result := r.collect(func(entry *dcEntry) bool {
		if !entry.dc.HasRole(role) {
			if r.debug {
				logging.Debugf("%s GetAllDCsWithRole: filtering out DC %s (lacks role %s, has %s)", r.logPrefix(), entry.dc.FQDN, formatRoleSet(role), formatRoleSet(entry.dc.Roles))
			}
			return false
		}
		return true
	})
	sort.SliceStable(result, func(first, second int) bool {
		firstHost, secondHost := strings.ToLower(result[first].FQDN), strings.ToLower(result[second].FQDN)
		firstState, secondState := r.health[healthKey{firstHost, role}], r.health[healthKey{secondHost, role}]
		rank := func(state *endpointHealth) int {
			if state == nil || state.Status == HealthUnknown {
				return 1
			}
			if state.Status == HealthHealthy {
				return 0
			}
			return 2
		}
		if rank(firstState) != rank(secondState) {
			return rank(firstState) < rank(secondState)
		}
		firstEntry, secondEntry := r.entries[firstHost], r.entries[secondHost]
		if firstEntry.localSite != secondEntry.localSite {
			return firstEntry.localSite
		}
		firstPref, secondPref := firstEntry.preferences[role], secondEntry.preferences[role]
		if firstPref.priority != secondPref.priority {
			return firstPref.priority < secondPref.priority
		}
		return firstPref.weight > secondPref.weight
	})
	return r.weightedOrderLocked(result, role)
}

// testDNSCapability checks if a DC can act as a DNS server by:
// 1. Performing a direct DNS query to the DC's IP
// 2. Comparing with results from the DNS service singleton
// 3. Marking the DC as DNS-capable if results match
func (r *Router) testDNSCapability(host string, dc *DC) {
	if dc == nil || len(dc.IPs) == 0 || dc.FQDN == "" {
		return
	}
	if !dns.IsResolverInitialized() {
		logging.Debugf("%s DNS capability probe deferred: global resolver is not initialized", r.logPrefix())
		return
	}

	debugEnabled := r.debugLoggingEnabled()
	key := fmt.Sprintf("rolecheck|dns|%s", strings.ToLower(host))
	result, _, shared := roleCheckSingleflight.Do(key, func() (interface{}, error) {
		if debugEnabled {
			logging.Debugf("%s Starting DNS capability test for %s (IPs: %v)", r.logPrefix(), dc.FQDN, dc.IPs)
		}

		// Use first available IP for testing
		dcIP := dc.IPs[0]

		// Create a direct resolver to the DC's IP
		directResolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(ctx, network, net.JoinHostPort(dcIP.String(), "53"))
			},
		}

		// Query the DC's FQDN via the direct resolver
		directCtx, directCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer directCancel()
		directAddrs, err := directResolver.LookupHost(directCtx, dc.FQDN)
		if err != nil {
			if debugEnabled {
				logging.Debugf("%s DNS capability test failed for %s (direct query to %s): %v", r.logPrefix(), dc.FQDN, dcIP.String(), err)
			}
			return false, nil
		}

		// Query the same FQDN via the DNS service singleton
		singletonResolver := dns.GetResolver()
		singletonCtx, singletonCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer singletonCancel()
		singletonAddrs, err := singletonResolver.LookupHost(singletonCtx, dc.FQDN)
		if err != nil {
			if debugEnabled {
				logging.Debugf("%s DNS capability test failed for %s (singleton query): %v", r.logPrefix(), dc.FQDN, err)
			}
			return false, nil
		}

		// Compare results - if they have at least one address in common, DC is likely DNS-capable
		for _, daddr := range directAddrs {
			for _, saddr := range singletonAddrs {
				if daddr == saddr {
					return true, nil
				}
			}
		}

		if debugEnabled {
			logging.Debugf("%s DNS capability test inconclusive for %s - direct results %v != singleton results %v",
				r.logPrefix(), dc.FQDN, directAddrs, singletonAddrs)
		}

		return false, nil
	})

	dnsCapable, _ := result.(bool)
	if debugEnabled && shared {
		logging.Debugf("%s Reused in-flight DNS role check for %s", r.logPrefix(), host)
	}
	if dnsCapable {
		r.markDCRole(host, DCRoleDNS)
		logging.Infof("%s DNS capability test passed for %s - marked as DNS-capable", r.logPrefix(), dc.FQDN)
	}
}

// parseIPs converts a slice of IP strings to netip.Addr values.
// Invalid IPs are silently skipped.
func parseIPs(ips []string) []netip.Addr {
	if len(ips) == 0 {
		return []netip.Addr{}
	}
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ipStr := range ips {
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// _ensureEntry gets or creates a DC entry. Must be called with lock held.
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

// _addDC updates an entry with IPs, logs the addition, and returns true if it's a new DC.
// Must be called with lock held. Does NOT fire callbacks or test DNS.
func (r *Router) _addDC(host string, ips []string, localSite bool, eventType string) bool {
	entry := r._ensureEntry(host)
	isNewDC := len(entry.dc.IPs) == 0 && !entry.localSite

	if len(ips) > 0 {
		addresses := parseIPs(ips)
		sort.Slice(addresses, func(first, second int) bool { return addresses[first].Less(addresses[second]) })
		if !slices.Equal(entry.dc.IPs, addresses) {
			old := *entry.dc.clone()
			r.invalidateHealthLocked(strings.ToLower(host))
			entry.dc.IPs = addresses
			r.retireHealthLocked([]DC{old})
		}
		entry.dc.IPs = addresses
	}
	entry.seenAt = r.nowLocked()

	if localSite {
		entry.localSite = true
	}

	if isNewDC && r.debug {
		logging.Debugf("%s Added new DC (%s): %s (IPs: %v)", r.logPrefix(), eventType, host, entry.dc.IPs)
	}

	return isNewDC
}

// _fireNewDCCallbacks fires the OnDcAdd callback and starts DNS capability testing.
// Must be called outside the lock.
func (r *Router) _fireNewDCCallbacks(host string, dc *DC) {
	if dc == nil || dc.FQDN == "" {
		return
	}

	// Get callback under lock
	r.mu.RLock()
	onDcAdd := r.onDcAdd
	r.mu.RUnlock()

	// Fire callback
	if onDcAdd != nil {
		go onDcAdd(host, dc.clone())
	}

	// Test DNS capability
	if len(dc.IPs) > 0 {
		go r.testDNSCapability(host, dc)
	}
}

func (r *Router) upsert(host string, ips []string) {
	r.mu.Lock()
	isNewDC := r._addDC(host, ips, false, "domain SRV")
	var dcCopy DC
	if isNewDC {
		dcCopy = *r.entries[strings.ToLower(host)].dc.clone()
	}
	r.mu.Unlock()

	// Fire callbacks for new DCs
	if isNewDC {
		r._fireNewDCCallbacks(host, &dcCopy)
	}
}

func (r *Router) upsertLocalSite(host string, ips []string) {
	r.mu.Lock()
	isNewDC := r._addDC(host, ips, true, "site SRV")
	var dcCopy DC
	if isNewDC {
		dcCopy = *r.entries[strings.ToLower(host)].dc.clone()
	}
	r.mu.Unlock()

	// Fire callbacks for new DCs
	if isNewDC {
		r._fireNewDCCallbacks(host, &dcCopy)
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
		copy := entry.dc
		copy.IPs = append([]netip.Addr(nil), copy.IPs...)
		result = append(result, copy)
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

func (r *Router) OnTopology(callback func(TopologySnapshot)) func() {
	if callback == nil {
		return func() {}
	}
	r.mu.Lock()
	if r.topologyHooks == nil {
		r.topologyHooks = make(map[uint64]func(TopologySnapshot))
	}
	r.nextWatcherID++
	id := r.nextWatcherID
	r.topologyHooks[id] = callback
	r.mu.Unlock()
	return func() { r.mu.Lock(); delete(r.topologyHooks, id); r.mu.Unlock() }
}

func (r *Router) publishTopology() {
	r.mu.Lock()
	r.topologyGeneration++
	snapshot := TopologySnapshot{Generation: r.topologyGeneration, DCs: r.collect(func(*dcEntry) bool { return true })}
	callbacks := make([]func(TopologySnapshot), 0, len(r.topologyHooks))
	for _, callback := range r.topologyHooks {
		callbacks = append(callbacks, callback)
	}
	r.mu.Unlock()
	for _, callback := range callbacks {
		copy := TopologySnapshot{Generation: snapshot.Generation, DCs: append([]DC(nil), snapshot.DCs...)}
		for index := range copy.DCs {
			copy.DCs[index].IPs = append([]netip.Addr(nil), copy.DCs[index].IPs...)
		}
		callback(copy)
	}
}

func (r *Router) weightedOrderLocked(candidates []DC, role DCRole) []DC {
	groupKey := func(dc DC) string {
		host := strings.ToLower(dc.FQDN)
		entry := r.entries[host]
		status := HealthUnknown
		if state := r.health[healthKey{host, role}]; state != nil {
			status = state.Status
		}
		return fmt.Sprintf("%s|%t|%d", status, entry.localSite, entry.preferences[role].priority)
	}
	ordered := make([]DC, 0, len(candidates))
	for start := 0; start < len(candidates); {
		end := start + 1
		for end < len(candidates) && groupKey(candidates[end]) == groupKey(candidates[start]) {
			end++
		}
		group := append([]DC(nil), candidates[start:end]...)
		for len(group) > 0 {
			total := 0
			for _, dc := range group {
				total += int(r.entries[strings.ToLower(dc.FQDN)].preferences[role].weight)
			}
			selected := 0
			if total > 0 {
				draw := rand.IntN(total)
				if r.srvDraw != nil {
					draw = r.srvDraw(total)
				}
				for index, dc := range group {
					draw -= int(r.entries[strings.ToLower(dc.FQDN)].preferences[role].weight)
					if draw < 0 {
						selected = index
						break
					}
				}
			}
			ordered = append(ordered, group[selected])
			group = append(group[:selected], group[selected+1:]...)
		}
		start = end
	}
	return ordered
}
