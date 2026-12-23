package route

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
	now := r.nowLocked()
	key := healthKey{host, role}
	state := r.health[key]
	if state == nil {
		r.healthGeneration++
		state = &endpointHealth{HealthSnapshot: HealthSnapshot{Host: host, Role: role, Status: HealthUnknown, Generation: r.healthGeneration, At: now}}
		r.health[key] = state
	}
	stale := false
	if entry := r.entries[host]; entry != nil {
		stale = now.Sub(state.At) > healthStaleAfter || (state.Status == HealthUnknown && (entry.seenAt.IsZero() || now.Sub(entry.seenAt) > healthStaleAfter))
	}
	probe := state.failures > 0 || stale
	if probe && (state.probing || now.Before(state.NextProbe)) {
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
	reachable := kind == FailureNotFound || kind == FailureCredentials || kind == FailureAuthorization
	if err != nil && !retryableFailure(kind) && kind != FailureProtection && !reachable {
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
	r.mu.Unlock()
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
	case retryableFailure(kind):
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
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.protectionRevision
}

// Health returns an endpoint's health for the role, or unknown if unobserved.
func (r *Router) Health(host string, role DCRole) HealthSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneHealthLocked()
	if state := r.health[healthKey{strings.TrimSuffix(strings.ToLower(host), "."), role}]; state != nil {
		return state.HealthSnapshot
	}
	return HealthSnapshot{Host: host, Role: role, Status: HealthUnknown}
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
