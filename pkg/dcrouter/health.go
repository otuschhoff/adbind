package dcrouter

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"time"
)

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

const (
	HealthUnknown     HealthStatus = "unknown"
	HealthHealthy     HealthStatus = "healthy"
	HealthDegraded    HealthStatus = "degraded"
	HealthUnavailable HealthStatus = "unavailable"
	HealthStopped     HealthStatus = "stopped"
)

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

func (r *Router) BeginAttempt(host string, role DCRole) (Attempt, bool) {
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

func (r *Router) FinishAttempt(attempt Attempt, err error) {
	r.mu.Lock()
	r.pruneHealthLocked()
	state := r.health[healthKey{attempt.Host, attempt.Role}]
	if r.healthStopped || state == nil || state.Generation != attempt.Generation {
		r.mu.Unlock()
		return
	}
	kind := ClassifyError(err)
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
	if err != nil && !Retryable(err) && kind != FailureProtection && kind != FailureNotFound && kind != FailureCredentials && kind != FailureAuthorization {
		r.mu.Unlock()
		return
	}
	state.applied = attempt.sequence
	state.At = r.nowLocked()
	if kind == FailureProtection {
		state.Status = HealthDegraded
		state.Reason = FailureProtection
		state.NextProbe = time.Time{}
	} else if err == nil || kind == FailureNotFound || kind == FailureCredentials || kind == FailureAuthorization {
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
	} else if Retryable(err) {
		state.successes = 0
		if state.failures < healthFailureExponent {
			state.failures++
		}
		delay := healthInitialBackoff << (state.failures - 1)
		if delay > healthMaximumBackoff {
			delay = healthMaximumBackoff
		}
		jitter := rand.Float64()
		if r.healthJitter != nil {
			jitter = r.healthJitter()
		}
		delay = time.Duration(float64(delay) * (healthJitterMinimum + healthJitterWidth*jitter))
		if delay > healthMaximumBackoff {
			delay = healthMaximumBackoff
		}
		state.Status = HealthUnavailable
		state.Reason = kind
		state.NextProbe = state.At.Add(delay)
	} else {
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
		callback(snap)
	}
}

func (r *Router) ProtectionRevision() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.protectionRevision
}

func (r *Router) Health(host string, role DCRole) HealthSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneHealthLocked()
	if state := r.health[healthKey{strings.TrimSuffix(strings.ToLower(host), "."), role}]; state != nil {
		return state.HealthSnapshot
	}
	return HealthSnapshot{Host: host, Role: role, Status: HealthUnknown}
}

func (r *Router) ServiceHealth(role DCRole) HealthSnapshot {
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
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneHealthLocked()
	var states []*endpointHealth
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

func (r *Router) OnHealth(callback func(HealthSnapshot)) func() {
	if callback == nil {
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
	candidates := make(map[string]bool)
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
func (r *Router) HealthCapacity() (records, unrouted int, retired, expired uint64) {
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
