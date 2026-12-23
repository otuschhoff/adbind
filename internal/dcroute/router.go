// Package dcroute owns daemon controller selection, health, and generation state.
package dcroute

import (
	"cmp"
	"context"
	"maps"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/pkg/netutil"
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

// RoleName returns a human-readable label for a single DCRole flag.
func RoleName(role DCRole) string {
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
	orderedRoles := [...]DCRole{DCRoleLDAP, DCRoleKRB, DCRoleDNS, DCRoleNTP, DCRoleReadOnly, DCRoleFSMO}
	for _, role := range orderedRoles {
		if (roles & role) != 0 {
			namedRoles = append(namedRoles, RoleName(role))
		}
	}

	return strings.Join(namedRoles, ",")
}

// Lifecycle callbacks receive owned snapshots and may reenter the router.
// Registration changes do not cancel notifications already snapshotted.
// Add/role-add callbacks run asynchronously; removal observers run inline.
type (
	// OnDcAdd reports a newly routed domain controller.
	OnDcAdd func(host string, dc *DC)
	// OnDcRemove reports removal of a domain controller from routing.
	OnDcRemove func(host string, dc *DC)
	// OnDcRoleAddLDAP reports that a controller gained the LDAP role.
	OnDcRoleAddLDAP func(host string, dc *DC)
	// OnDcRoleRemoveLDAP reports that a controller lost the LDAP role.
	OnDcRoleRemoveLDAP func(host string, dc *DC)
	// OnDcRoleAddKRB reports that a controller gained the Kerberos role.
	OnDcRoleAddKRB func(host string, dc *DC)
	// OnDcRoleRemoveKRB reports that a controller lost the Kerberos role.
	OnDcRoleRemoveKRB func(host string, dc *DC)
	// OnDcRoleAddDNS reports that a controller gained the DNS role.
	OnDcRoleAddDNS func(host string, dc *DC)
	// OnDcRoleRemoveDNS reports that a controller lost the DNS role.
	OnDcRoleRemoveDNS func(host string, dc *DC)
)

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

// TopologySnapshot reports the router's DCs at a particular topology generation.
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
	options             Options
	workers             workers
	roleFlights         netutil.Flights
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
	if r != nil && r.options.LogPrefix != nil {
		return r.options.LogPrefix(r.domain)
	}
	return "[DCROUTER]"
}

// NewRouter creates a new DC router.
func NewRouter(options ...Options) *Router {
	var opts Options
	if len(options) != 0 {
		opts = options[0]
	}
	return &Router{
		options: opts, domain: opts.Domain, debug: opts.Debug,
		entries:            make(map[string]*dcEntry),
		onDcRoleAddLDAPSub: make(map[uint64]OnDcRoleAddLDAP),
		onDcRoleAddKRBSub:  make(map[uint64]OnDcRoleAddKRB),
	}
}

// Fork copies the router's topology into a new router without its callbacks or health history.
func (r *Router) Fork() *Router {
	if r == nil {
		return NewRouter()
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	fork := NewRouter(r.options)
	fork.domain, fork.localSiteName, fork.debug = r.domain, r.localSiteName, r.debug
	fork.order = append([]string(nil), r.order...)
	fork.topologyGeneration, fork.domainAuthoritative = r.topologyGeneration, r.domainAuthoritative
	fork.domainHosts = make(map[string]bool, len(r.domainHosts))
	maps.Copy(fork.domainHosts, r.domainHosts)

	for host, entry := range r.entries {
		cloned := *entry
		cloned.dc.IPs = append([]netip.Addr(nil), entry.dc.IPs...)
		cloned.preferences = make(map[DCRole]srvPreference, len(entry.preferences))
		maps.Copy(cloned.preferences, entry.preferences)
		fork.entries[host] = &cloned
	}
	return fork
}

// SeedProtectedLDAP pins metadata already verified by the generation's
// protected LDAP probe. Unlike discovery it performs no network probing.
func (r *Router) SeedProtectedLDAP(dc DC) {
	if r == nil {
		return
	}
	r.mu.Lock()
	entry := r._ensureEntry(strings.ToLower(strings.TrimSuffix(dc.FQDN, ".")))
	entry.dc.IPs = append([]netip.Addr(nil), dc.IPs...)
	entry.dc.Roles |= DCRoleLDAP
	r.mu.Unlock()
	r.publishTopology()
}

// RoutingIdentity returns a snapshot of routing metadata, independent of health history.
func (r *Router) RoutingIdentity() any {
	if r == nil {
		return nil
	}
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
		if entry == nil {
			continue
		}
		policies := make(map[DCRole]preference, len(entry.preferences))
		for role, policy := range entry.preferences {
			policies[role] = preference{policy.priority, policy.weight}
		}
		entries = append(entries, endpoint{DC: dc, LocalSite: entry.localSite, Preferences: policies})
	}
	slices.SortFunc(entries, func(left, right endpoint) int { return cmp.Compare(left.DC.FQDN, right.DC.FQDN) })
	return struct {
		Domain  string
		Site    string
		Entries []endpoint
	}{r.domain, r.localSiteName, entries}
}

// SetDebug enables or disables debug logging for this router.
func (r *Router) SetDebug(enabled bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.debug = enabled
	r.mu.Unlock()
	if enabled {
		r.logf("info", "%s Debug logging enabled for router", r.logPrefix())
	}
}

func (r *Router) debugLoggingEnabled() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.debug
}

// Event callback registration methods

// SetOnDcAdd replaces the callback for newly discovered DCs.
func (r *Router) SetOnDcAdd(cb OnDcAdd) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcAdd = cb
}

// SetOnDcRemove replaces the callback for removed DCs.
func (r *Router) SetOnDcRemove(cb OnDcRemove) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRemove = cb
}

// SetOnDcRoleAddLDAP replaces the primary LDAP role-add callback, leaving subscribers intact.
func (r *Router) SetOnDcRoleAddLDAP(cb OnDcRoleAddLDAP) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleAddLDAP = cb
}

// AddOnDcRoleAddLDAP registers an additional LDAP-role-added listener without replacing the primary callback.
// Returns an unsubscribe function to remove the listener.
func (r *Router) AddOnDcRoleAddLDAP(cb OnDcRoleAddLDAP) func() {
	if r == nil || cb == nil {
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
	if r == nil || cb == nil {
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

// SetOnDcRoleRemoveLDAP replaces the callback for LDAP role removal.
func (r *Router) SetOnDcRoleRemoveLDAP(cb OnDcRoleRemoveLDAP) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleRemoveLDAP = cb
}

// SetOnDcRoleAddKRB replaces the primary Kerberos role-add callback, leaving subscribers intact.
func (r *Router) SetOnDcRoleAddKRB(cb OnDcRoleAddKRB) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleAddKRB = cb
}

// SetOnDcRoleRemoveKRB replaces the callback for Kerberos role removal.
func (r *Router) SetOnDcRoleRemoveKRB(cb OnDcRoleRemoveKRB) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleRemoveKRB = cb
}

// SetOnDcRoleAddDNS replaces the callback for DNS role addition.
func (r *Router) SetOnDcRoleAddDNS(cb OnDcRoleAddDNS) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleAddDNS = cb
}

// SetOnDcRoleRemoveDNS replaces the callback for DNS role removal.
func (r *Router) SetOnDcRoleRemoveDNS(cb OnDcRoleRemoveDNS) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onDcRoleRemoveDNS = cb
}

// markDCRole adds a role to a DC in the router.
func (r *Router) markDCRole(host string, role DCRole) {
	if r == nil {
		return
	}
	r.mu.Lock()
	entry := r._ensureEntry(host)
	isNewDC := len(entry.dc.IPs) == 0 && !entry.localSite
	if isNewDC && r.debug {
		r.logf("debug", "%s Added new DC (role marking): %s (role: %s)", r.logPrefix(), host, formatRoleSet(role))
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
	callbacks := r.roleAddCallbacksLocked()
	r.mu.Unlock()

	if debugEnabled {
		r.logRoleMark(host, role, dcCopy.Roles, roleChanged)
	}
	if !roleChanged {
		return
	}
	r.persist()
	r.publishTopology()
	r.fireRoleAddCallbacks(host, dcCopy, role&^oldRoles, callbacks)
}

type roleAddCallbacks struct {
	ldap     OnDcRoleAddLDAP
	krb      OnDcRoleAddKRB
	dns      OnDcRoleAddDNS
	ldapSubs []OnDcRoleAddLDAP
	krbSubs  []OnDcRoleAddKRB
}

func (r *Router) roleAddCallbacksLocked() roleAddCallbacks {
	callbacks := roleAddCallbacks{
		ldap:     r.onDcRoleAddLDAP,
		krb:      r.onDcRoleAddKRB,
		dns:      r.onDcRoleAddDNS,
		ldapSubs: make([]OnDcRoleAddLDAP, 0, len(r.onDcRoleAddLDAPSub)),
		krbSubs:  make([]OnDcRoleAddKRB, 0, len(r.onDcRoleAddKRBSub)),
	}
	for _, cb := range r.onDcRoleAddLDAPSub {
		if cb != nil {
			callbacks.ldapSubs = append(callbacks.ldapSubs, cb)
		}
	}
	for _, cb := range r.onDcRoleAddKRBSub {
		if cb != nil {
			callbacks.krbSubs = append(callbacks.krbSubs, cb)
		}
	}
	return callbacks
}

func (r *Router) logRoleMark(host string, role, allRoles DCRole, roleChanged bool) {
	if roleChanged {
		r.logf("debug", "%s Marked DC %s with role: %s (all roles: %s)", r.logPrefix(), host, formatRoleSet(role), formatRoleSet(allRoles))
		return
	}
	r.logf("debug", "%s DC %s already has role: %s (all roles: %s)", r.logPrefix(), host, formatRoleSet(role), formatRoleSet(allRoles))
	if role&DCRoleKRB != 0 {
		r.logf("debug", "%s Backtrace for duplicate KRB role mark on %s:\n%s", r.logPrefix(), host, strings.TrimSpace(string(debug.Stack())))
	}
}

func (r *Router) fireRoleAddCallbacks(host string, dc *DC, added DCRole, callbacks roleAddCallbacks) {
	if added&DCRoleLDAP != 0 {
		if callbacks.ldap != nil {
			r.async(func(context.Context) { callbacks.ldap(host, dc.clone()) })
		}
		for _, cb := range callbacks.ldapSubs {
			r.async(func(context.Context) { cb(host, dc.clone()) })
		}
	}
	if added&DCRoleKRB != 0 {
		if callbacks.krb != nil {
			r.async(func(context.Context) { callbacks.krb(host, dc.clone()) })
		}
		for _, cb := range callbacks.krbSubs {
			r.async(func(context.Context) { cb(host, dc.clone()) })
		}
	}
	if added&DCRoleDNS != 0 && callbacks.dns != nil {
		r.async(func(context.Context) { callbacks.dns(host, dc.clone()) })
	}
}

// HasRole checks if a DC has a specific role.
func (dc *DC) HasRole(role DCRole) bool {
	return (dc.Roles & role) != 0
}

// SetLocalSite records the local site name.
func (r *Router) SetLocalSite(site string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	oldSite := r.localSiteName
	r.localSiteName = strings.ToLower(site)
	if r.debug {
		r.logf("info", "%s Local site changed: %s -> %s", r.logPrefix(), oldSite, r.localSiteName)
	}
}

// UpdateDomainSRV updates the router with SRV results for all DCs.
func (r *Router) UpdateDomainSRV(addrs []*net.SRV, resolve func(host string) ([]string, error)) {
	if r == nil {
		return
	}
	ordered := orderSRV(addrs)
	hosts := orderedSRVHosts(ordered)
	if len(hosts) == 0 {
		return
	}

	resolvedByHost := resolveHostsParallel(hosts, resolve)

	entries := make([]string, 0, len(hosts))
	for _, host := range hosts {
		ips := resolvedByHost[strings.ToLower(host)]
		r.upsertHost(host, ips, false, "domain SRV")
		entries = append(entries, strings.ToLower(host))
	}
	seen := make(map[string]struct{}, len(entries))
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
	removed := r.applyDomainOrderLocked(unique)
	r.updateDomainPreferencesLocked(ordered)
	onRemove := r.onDcRemove
	debugEnabled := r.debug
	r.mu.Unlock()
	if onRemove != nil {
		for _, dc := range removed {
			snapshot := dc
			r.safeCall("onDcRemove", func() { onRemove(snapshot.FQDN, &snapshot) })
		}
	}
	r.publishTopology()
	r.persist()

	if debugEnabled {
		r.logf("info", "%s UpdateDomainSRV: configured %d DCs: %v", r.logPrefix(), len(unique), unique)
		if len(oldOrder) > 0 && len(oldOrder) != len(unique) {
			r.logf("info", "%s DC set changed: was %d DCs, now %d DCs", r.logPrefix(), len(oldOrder), len(unique))
		}
	}
}

func (r *Router) applyDomainOrderLocked(hosts []string) []DC {
	r.order = hosts
	removed := make([]DC, 0)
	members := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		members[host] = true
		if entry := r.entries[host]; entry != nil {
			entry.seenAt = r.nowLocked()
		}
	}
	priorHosts := r.domainHosts
	if !r.domainAuthoritative {
		priorHosts = make(map[string]bool, len(r.entries))
		for host := range r.entries {
			priorHosts[host] = true
		}
	}
	for host := range priorHosts {
		if members[host] {
			continue
		}
		if entry := r.entries[host]; entry != nil {
			removed = append(removed, *entry.dc.clone())
		}
		delete(r.entries, host)
	}
	r.retireHealthLocked(removed)
	r.domainHosts = members
	r.domainAuthoritative = true
	return removed
}

func (r *Router) updateDomainPreferencesLocked(ordered []*net.SRV) {
	for _, record := range ordered {
		host := strings.ToLower(strings.TrimSuffix(record.Target, "."))
		if entry := r.entries[host]; entry != nil {
			if entry.preferences == nil {
				entry.preferences = make(map[DCRole]srvPreference)
			}
			entry.preferences[DCRoleLDAP] = srvPreference{record.Priority, record.Weight}
		}
	}
}

// UpdateSiteSRV updates the router with SRV results for the local site.
func (r *Router) UpdateSiteSRV(site string, addrs []*net.SRV) {
	if r == nil {
		return
	}
	r.updateSiteSRV(site, addrs, r.resolve)
}

func (r *Router) updateSiteSRV(site string, addrs []*net.SRV, resolve func(string) ([]string, error)) {
	if r == nil {
		return
	}
	hosts := siteSRVHosts(addrs)
	r.updateResolvedSite(site, hosts, resolveHostsParallel(hosts, resolve))
}

func siteSRVHosts(addrs []*net.SRV) []string {
	return orderedSRVHosts(orderSRV(addrs))
}

func orderedSRVHosts(ordered []*net.SRV) []string {
	hosts := make([]string, 0, len(ordered))
	for _, addr := range ordered {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		hosts = append(hosts, host)
	}
	return hosts
}

// UpdateResolvedSiteSRV applies site records without resolving any targets.
// Addresses are keyed by lowercase host names without a trailing dot.
func (r *Router) UpdateResolvedSiteSRV(site string, records []*net.SRV, addresses map[string][]string) {
	if r == nil {
		return
	}
	r.updateResolvedSite(site, siteSRVHosts(records), addresses)
}

func (r *Router) updateResolvedSite(site string, hosts []string, addresses map[string][]string) {
	for _, host := range hosts {
		r.upsertHost(host, addresses[strings.ToLower(host)], true, "site SRV")
	}
	r.SetLocalSite(site)
	r.persist()
}

func resolveHostsParallel(hosts []string, resolve func(host string) ([]string, error)) map[string][]string {
	if resolve == nil || len(hosts) == 0 {
		return make(map[string][]string)
	}
	results := discovery.ResolveHosts(context.Background(), hosts, func(_ context.Context, host string) ([]string, error) {
		return resolve(host)
	})
	addresses := make(map[string][]string, len(results))
	for host, result := range results {
		addresses[host] = result.Addresses
	}
	return addresses
}

// GetLocalSiteDc returns one local-site DC if available.

func (r *Router) testDNSCapability(ctx context.Context, host string, dc *DC) {
	if r.options.ProbeDNS != nil {
		r.options.ProbeDNS(ctx, r, host, dc)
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
	if r.entries == nil {
		r.entries = make(map[string]*dcEntry)
	}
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
		slices.SortFunc(addresses, netip.Addr.Compare)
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
		r.logf("debug", "%s Added new DC (%s): %s (IPs: %v)", r.logPrefix(), eventType, host, entry.dc.IPs)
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
		r.async(func(context.Context) { onDcAdd(host, dc.clone()) })
	}

	// Test DNS capability
	if len(dc.IPs) > 0 {
		r.async(func(ctx context.Context) { r.testDNSCapability(ctx, host, dc) })
	}
}

func (r *Router) upsertHost(host string, ips []string, localSite bool, eventType string) {
	r.mu.Lock()
	isNewDC := r._addDC(host, ips, localSite, eventType)
	var dcCopy DC
	if entry := r.entries[strings.ToLower(host)]; isNewDC && entry != nil {
		dcCopy = *entry.dc.clone()
	}
	r.mu.Unlock()

	// Fire callbacks for new DCs
	if isNewDC {
		r._fireNewDCCallbacks(host, &dcCopy)
	}
}

// OnTopology registers a callback invoked with the current and subsequent topology snapshots.
func (r *Router) OnTopology(callback func(TopologySnapshot)) func() {
	if r == nil || callback == nil {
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
		update := TopologySnapshot{Generation: snapshot.Generation, DCs: append([]DC(nil), snapshot.DCs...)}
		for index := range update.DCs {
			update.DCs[index].IPs = append([]netip.Addr(nil), update.DCs[index].IPs...)
		}
		r.safeCall("OnTopology", func() { callback(update) })
	}
}
