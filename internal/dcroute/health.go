package dcroute

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"time"
)

// HealthStatus describes whether an endpoint or service is usable.
type HealthStatus string

// Recovery requires repeated success; stale routes are revalidated by a single probe.
const (
	healthStaleAfter        = 15 * time.Minute
	healthRecoverySuccesses = 2
	healthFailureExponent   = 8
	healthInitialBackoff    = 250 * time.Millisecond
	healthMaximumBackoff    = 30 * time.Second
	healthJitterMinimum     = 0.8
	healthJitterWidth       = 0.4
)

// Health statuses describe the progression from untested to healthy, degraded,
// or unavailable. A closed router reports stopped service health.
const (
	HealthUnknown     HealthStatus = "unknown"
	HealthHealthy     HealthStatus = "healthy"
	HealthDegraded    HealthStatus = "degraded"
	HealthUnavailable HealthStatus = "unavailable"
	HealthStopped     HealthStatus = "stopped"
)

// HealthSnapshot records an endpoint or service's last observed health.
type HealthSnapshot struct {
	Host       string
	Role       DCRole
	Status     HealthStatus
	Reason     FailureKind
	Generation uint64
	Revision   uint64
	At         time.Time
	NextProbe  time.Time
}

// Attempt identifies an admitted endpoint operation and its health generation.
type Attempt struct {
	Host       string
	Role       DCRole
	Generation uint64
	probe      bool
	sequence   uint64
}

type healthKey struct {
	host string
	role DCRole
}

type endpointHealth struct {
	HealthSnapshot
	failures  int
	successes int
	probing   bool
	issued    uint64
	applied   uint64
}

func (r *Router) nowLocked() time.Time {
	if r.healthClock != nil {
		return r.healthClock()
	}
	return time.Now().UTC()
}

// BeginAttempt admits an endpoint operation unless the router is stopped or a
// required probe is already in flight or still in backoff.
func (r *Router) BeginAttempt(host string, role DCRole) (Attempt, bool) {
	if r == nil {
		return Attempt{}, false
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneHealthLocked()
	if r.healthStopped {
		return Attempt{}, false
	}
	if r.health == nil {
		r.health = make(map[healthKey]*endpointHealth)
	}
	key := healthKey{host, role}
	state := r.health[key]
	if state == nil {
		r.healthGeneration++
		state = &endpointHealth{HealthSnapshot: HealthSnapshot{Host: host, Role: role, Status: HealthUnknown, Generation: r.healthGeneration, At: r.nowLocked()}}
		r.health[key] = state
	}
	stale := false
	if entry := r.entries[host]; entry != nil {
		stale = r.nowLocked().Sub(state.At) > healthStaleAfter || (state.Status == HealthUnknown && (entry.seenAt.IsZero() || r.nowLocked().Sub(entry.seenAt) > healthStaleAfter))
	}
	probe := state.failures > 0 || stale
	if probe && (state.probing || r.nowLocked().Before(state.NextProbe)) {
		return Attempt{}, false
	}
	if probe {
		state.probing = true
	}
	state.issued++
	return Attempt{Host: host, Role: role, Generation: state.Generation, probe: probe, sequence: state.issued}, true
}

// FinishAttempt records an admitted operation's outcome and notifies health
// observers of any published update.
func (r *Router) FinishAttempt(attempt Attempt, err error) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.pruneHealthLocked()
	state := r.health[healthKey{attempt.Host, attempt.Role}]
	if r.healthStopped || state == nil || state.Generation != attempt.Generation {
		r.mu.Unlock()
		return
	}
	kind := r.classify(err)
	if kind == FailureProtection {
		r.protectionRevision++
	}
	if attempt.sequence < state.applied {
		r.mu.Unlock()
		return
	}
	if attempt.probe {
		state.probing = false
	}
	if errors.Is(err, context.Canceled) {
		r.mu.Unlock()
		return
	}
	reachable := kind == FailureNotFound || kind == FailureCredentials || kind == FailureAuthorization
	if err != nil && !r.retryable(err) && kind != FailureProtection && !reachable {
		r.mu.Unlock()
		return
	}
	state.applied = attempt.sequence
	state.At = r.nowLocked()
	if !r.applyHealthOutcomeLocked(state, err, kind, reachable) {
		r.mu.Unlock()
		return
	}
	r.healthRevision++
	state.Revision = r.healthRevision
	snap := state.HealthSnapshot
	callbacks := make([]func(HealthSnapshot), 0, len(r.healthHooks))
	for _, callback := range r.healthHooks {
		callbacks = append(callbacks, callback)
	}
	r.mu.Unlock()
	for _, callback := range callbacks {
		r.safeCall("OnHealth", func() { callback(snap) })
	}
}

func (r *Router) applyHealthOutcomeLocked(state *endpointHealth, err error, kind FailureKind, reachable bool) bool {
	switch {
	case kind == FailureProtection:
		state.Status = HealthDegraded
		state.Reason = FailureProtection
		state.NextProbe = time.Time{}
	case err == nil || reachable:
		state.successes++
		state.Reason = FailureNone
		if kind == FailureCredentials || kind == FailureAuthorization {
			state.Reason = kind
		}

		if state.failures == 0 || state.successes >= healthRecoverySuccesses {
			state.Status = HealthHealthy
			state.failures = 0
			state.NextProbe = time.Time{}
		} else {
			state.Status = HealthDegraded
			state.NextProbe = state.At
		}
	case r.retryable(err):
		r.applyHealthBackoffLocked(state, kind)
	default:
		return false
	}
	return true
}

func (r *Router) applyHealthBackoffLocked(state *endpointHealth, kind FailureKind) {
	state.successes = 0
	if state.failures < healthFailureExponent {
		state.failures++
	}
	delay := min(healthInitialBackoff<<(state.failures-1), healthMaximumBackoff)
	jitter := rand.Float64() //nolint:gosec // Jitter spreads retry timing; it does not protect secrets.
	if r.healthJitter != nil {
		jitter = r.healthJitter()
	}
	delay = time.Duration(float64(delay) * (healthJitterMinimum + healthJitterWidth*jitter))
	state.Status = HealthUnavailable
	state.Reason = kind
	state.NextProbe = state.At.Add(min(delay, healthMaximumBackoff))
}

// ProtectionRevision counts admitted protection failures, including late
// outcomes that no longer update endpoint health.
func (r *Router) ProtectionRevision() uint64 {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.protectionRevision
}

// Health returns an endpoint's health for the role, or unknown if unobserved.
func (r *Router) Health(host string, role DCRole) HealthSnapshot {
	if r == nil {
		return HealthSnapshot{Host: host, Role: role, Status: HealthUnknown}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneHealthLocked()
	if state := r.health[healthKey{strings.TrimSuffix(strings.ToLower(host), "."), role}]; state != nil {
		return state.HealthSnapshot
	}
	return HealthSnapshot{Host: host, Role: role, Status: HealthUnknown}
}

// ServiceHealth aggregates all observed endpoints for the role.
func (r *Router) ServiceHealth(role DCRole) HealthSnapshot {
	if r == nil {
		return HealthSnapshot{Role: role, Status: HealthUnknown}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneHealthLocked()
	var states []*endpointHealth
	for _, state := range r.health {
		if state.Role == role {
			states = append(states, state)
		}
	}
	return r.aggregateHealthLocked(role, states)
}

// RouteHealth excludes bootstrap/retired endpoints from current route health
// and coalesces hostname/IP observations using the most recent applied outcome.
func (r *Router) RouteHealth(role DCRole) HealthSnapshot {
	if r == nil {
		return HealthSnapshot{Role: role, Status: HealthUnknown}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneHealthLocked()
	states := make([]*endpointHealth, 0, len(r.entries))
	for host, entry := range r.entries {
		if !entry.dc.HasRole(role) {
			continue
		}
		state := r.health[healthKey{host, role}]
		for _, address := range entry.dc.IPs {
			alias := r.health[healthKey{address.String(), role}]
			if alias != nil && (state == nil || alias.Revision > state.Revision) {
				state = alias
			}
		}
		if state != nil {
			states = append(states, state)
		}
	}
	return r.aggregateHealthLocked(role, states)
}

func (r *Router) aggregateHealthLocked(role DCRole, states []*endpointHealth) HealthSnapshot {
	snapshot := HealthSnapshot{Role: role, Status: HealthUnknown, Generation: r.healthGeneration, Revision: r.healthRevision}
	healthy, degraded, failed := 0, 0, 0
	for _, state := range states {
		if state.At.After(snapshot.At) {
			snapshot.At = state.At
		}
		if !state.NextProbe.IsZero() && (snapshot.NextProbe.IsZero() || state.NextProbe.Before(snapshot.NextProbe)) {
			snapshot.NextProbe = state.NextProbe
		}
		switch state.Status {
		case HealthHealthy:
			healthy++
		case HealthDegraded:
			degraded++
		case HealthUnavailable:
			failed++
			snapshot.Reason = state.Reason
		case HealthUnknown, HealthStopped:
			// Neither status contributes to the aggregate outcome counts.
		}
	}
	switch {
	case healthy > 0 && failed == 0 && degraded == 0:
		snapshot.Status = HealthHealthy
	case healthy > 0 || degraded > 0:
		snapshot.Status = HealthDegraded
	case failed > 0:
		snapshot.Status = HealthUnavailable
	}
	if r.healthStopped {
		snapshot.Status = HealthStopped
	}
	return snapshot
}

// OnHealth registers an observer and returns a function to unsubscribe it.
func (r *Router) OnHealth(callback func(HealthSnapshot)) func() {
	if r == nil || callback == nil {
		return func() {}
	}
	r.mu.Lock()
	if r.healthHooks == nil {
		r.healthHooks = make(map[uint64]func(HealthSnapshot))
	}
	r.nextWatcherID++
	id := r.nextWatcherID
	r.healthHooks[id] = callback
	r.mu.Unlock()
	return func() { r.mu.Lock(); delete(r.healthHooks, id); r.mu.Unlock() }
}

func (r *Router) invalidateHealthLocked(host string) {
	for key := range r.health {
		if key.host != host {
			continue
		}
		r.healthRevision++
		r.healthGeneration++
		r.healthRetired++
		delete(r.health, key)
	}
}

func (r *Router) healthOwnersLocked() map[string]DCRole {
	owners := make(map[string]DCRole, len(r.entries))
	for host, entry := range r.entries {
		owners[host] = ^DCRole(0)
		for _, address := range entry.dc.IPs {
			owners[address.String()] |= entry.dc.Roles
		}
	}
	return owners
}

// A shared address retains evidence while any current route owns its role.
func (r *Router) retireHealthLocked(retired []DC) {
	if len(retired) == 0 || len(r.health) == 0 {
		return
	}
	owners := r.healthOwnersLocked()
	candidates := make(map[string]bool, len(retired)*2)
	for _, dc := range retired {
		candidates[strings.ToLower(dc.FQDN)] = true
		for _, address := range dc.IPs {
			candidates[address.String()] = true
		}
	}
	for key := range r.health {
		if candidates[key.host] && owners[key.host]&key.role == 0 {
			r.healthRevision++
			r.healthGeneration++
			r.healthRetired++
			delete(r.health, key)
		}
	}
}

// Bootstrap observations have no topology owner. On health activity, sweep at
// the existing stale-health interval; idle routers need no background timer.
func (r *Router) pruneHealthLocked() {
	now := r.nowLocked()
	if now.Before(r.healthSweepAt) {
		return
	}
	r.healthSweepAt = now.Add(healthStaleAfter)
	owners := r.healthOwnersLocked()
	for key, state := range r.health {
		if owners[key.host]&key.role == 0 && !now.Before(state.At.Add(healthStaleAfter)) {
			r.healthRevision++
			r.healthGeneration++
			r.healthExpired++
			delete(r.health, key)
		}
	}
}

// HealthCapacity reports current ownership and process-lifetime pruning counts.
func (r *Router) HealthCapacity() (records, unrouted int, retired, expired uint64) { //nolint:nonamedreturns // Preserve the named results in the exported declaration.
	if r == nil {
		return 0, 0, 0, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneHealthLocked()
	owners := r.healthOwnersLocked()
	for key := range r.health {
		if owners[key.host]&key.role == 0 {
			unrouted++
		}
	}
	return len(r.health), unrouted, r.healthRetired, r.healthExpired
}
