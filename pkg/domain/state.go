package domain

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

// ErrStopped indicates that the domain generation has shut down.
var ErrStopped = errors.New("domain stopped")

// State describes the domain's lifecycle and current level of readiness.
type State int

// Target identifies a readiness condition to observe or wait for.
type Target int

// Domain lifecycle and readiness states.
const (
	StateCreated State = iota
	StateDCRouterReady
	StateDNSReady
	StateDiscovered
	StateKRBOnline
	StateLDAPOnline
	StateOnline
	StateStopped
)

// Readiness targets for individual services or the whole domain.
const (
	TargetDNSOnline Target = iota
	TargetKRBOnline
	TargetLDAPOnline
	TargetOnline
)

// StateSnapshot identifies a domain's state, when it was entered, and its generation.
type StateSnapshot struct {
	Domain     string
	State      State
	At         time.Time
	Generation uint64
}

// TargetSnapshot records the domain state and generation when a target was
// observed satisfied. At is the timestamp of the recorded state.
type TargetSnapshot struct {
	Domain     string
	Target     Target
	State      State
	At         time.Time
	Generation uint64
}

func (s State) String() string {
	switch s {
	case StateCreated:
		return "created"
	case StateDCRouterReady:
		return "dcrouter-ready"
	case StateDNSReady:
		return "dns-ready"
	case StateDiscovered:
		return "discovered"
	case StateKRBOnline:
		return "krb-online"
	case StateLDAPOnline:
		return "ldap-online"
	case StateOnline:
		return "online"
	case StateStopped:
		return "stopped"
	default:
		return "unknown"
	}
}

func (t Target) String() string {
	switch t {
	case TargetDNSOnline:
		return "dns-online"
	case TargetKRBOnline:
		return "krb-online"
	case TargetLDAPOnline:
		return "ldap-online"
	case TargetOnline:
		return "online"
	default:
		return "unknown"
	}
}

// State returns the domain's current lifecycle and readiness state.
func (d *Domain) State() State {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return d.state
}

// StateSnapshot returns a consistent view of the current state and its transition metadata.
func (d *Domain) StateSnapshot() StateSnapshot {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return StateSnapshot{Domain: d.dnsDomain, State: d.state, At: d.stateAt, Generation: d.stateGeneration}
}

// OnState registers an asynchronous callback for future transitions into state.
// It does not replay the current state, and notifications can be dropped when
// callback capacity is exhausted. The returned function removes the registration.
func (d *Domain) OnState(state State, fn func(StateSnapshot)) func() {
	if fn == nil {
		return func() {}
	}

	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if d.stateHooks[state] == nil {
		d.stateHooks[state] = make(map[uint64]func(StateSnapshot))
	}
	id := d.nextHookID
	d.nextHookID++
	d.stateHooks[state][id] = fn
	return func() {
		d.stateMu.Lock()
		defer d.stateMu.Unlock()
		if hooks := d.stateHooks[state]; hooks != nil {
			delete(hooks, id)
			if len(hooks) == 0 {
				delete(d.stateHooks, state)
			}
		}
	}
}

// OnTarget registers an asynchronous callback for transitions that satisfy
// target and attempts to notify it immediately if target is already satisfied.
// Notifications can be dropped when callback capacity is exhausted. The
// returned function removes the registration.
func (d *Domain) OnTarget(target Target, fn func(TargetSnapshot)) func() {
	if fn == nil {
		return func() {}
	}

	d.stateMu.Lock()
	if d.targetHooks[target] == nil {
		d.targetHooks[target] = make(map[uint64]func(TargetSnapshot))
	}
	id := d.nextHookID
	d.nextHookID++
	d.targetHooks[target][id] = fn
	satisfied := d.targetSatisfiedLocked(target)
	snap := TargetSnapshot{Domain: d.dnsDomain, Target: target, State: d.state, At: d.stateAt, Generation: d.stateGeneration}
	d.stateMu.Unlock()
	if satisfied {
		d.dispatchHook(snap.Generation, false, func() { fn(snap) })
	}
	return func() {
		d.stateMu.Lock()
		defer d.stateMu.Unlock()
		if hooks := d.targetHooks[target]; hooks != nil {
			delete(hooks, id)
			if len(hooks) == 0 {
				delete(d.targetHooks, target)
			}
		}
	}
}

// WaitFor blocks until target is satisfied, the domain stops, or ctx ends.
// It returns ErrStopped if it observes that the domain has stopped. A nil
// context waits without a caller deadline or cancellation.
func (d *Domain) WaitFor(ctx context.Context, target Target) error {
	if ctx == nil {
		ctx = context.Background()
	}

	for {
		d.stateMu.Lock()
		if d.stateStopped {
			d.stateMu.Unlock()
			return ErrStopped
		}
		if d.targetSatisfiedLocked(target) {
			d.stateMu.Unlock()
			return nil
		}
		ch := make(chan struct{})
		d.targetWaiters[target] = append(d.targetWaiters[target], ch)
		d.stateMu.Unlock()

		select {
		case <-ch:
			continue
		case <-ctx.Done():
			d.removeTargetWaiter(target, ch)
			return fmt.Errorf("wait for domain readiness: %w", ctx.Err())
		}
	}
}

func (d *Domain) removeTargetWaiter(target Target, ch chan struct{}) {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	waiters := d.targetWaiters[target]
	for index, waiter := range waiters {
		if waiter == ch {
			waiters = append(waiters[:index], waiters[index+1:]...)
			break
		}
	}
	if len(waiters) == 0 {
		delete(d.targetWaiters, target)
		return
	}
	d.targetWaiters[target] = waiters
}

func (d *Domain) setState(state State) {
	d.updateState(state, nil)
}

func (d *Domain) updateState(state State, apply func() bool) {
	now := time.Now().UTC()

	d.stateMu.Lock()
	prevState := d.state
	prevTarget := map[Target]bool{
		TargetDNSOnline:  d.targetSatisfiedLocked(TargetDNSOnline),
		TargetKRBOnline:  d.targetSatisfiedLocked(TargetKRBOnline),
		TargetLDAPOnline: d.targetSatisfiedLocked(TargetLDAPOnline),
		TargetOnline:     d.targetSatisfiedLocked(TargetOnline),
	}
	if apply != nil && !apply() {
		d.stateMu.Unlock()
		return
	}

	d.applyStateSignalLocked(state)
	nextState := d.deriveStateLocked()
	if nextState == prevState {
		d.stateMu.Unlock()
		return
	}

	d.state = nextState
	d.stateAt = now
	snap := StateSnapshot{Domain: d.dnsDomain, State: nextState, At: now, Generation: d.stateGeneration}

	stateHooks := make([]func(StateSnapshot), 0, len(d.stateHooks[nextState]))
	for _, hook := range d.stateHooks[nextState] {
		stateHooks = append(stateHooks, hook)
	}
	targetNotifs, waiters := d.collectTargetNotificationsLocked(prevTarget, nextState, now)
	waiters = d.collectStoppedWaitersLocked(waiters)
	d.stateMu.Unlock()

	for _, hook := range stateHooks {
		callback := hook
		d.dispatchHook(snap.Generation, nextState == StateStopped, func() { callback(snap) })
	}
	for _, notif := range targetNotifs {
		n := notif
		d.dispatchHook(n.snap.Generation, false, func() { n.fn(n.snap) })
	}
	for _, ch := range waiters {
		close(ch)
	}
}

type targetNotification struct {
	fn   func(TargetSnapshot)
	snap TargetSnapshot
}

func (d *Domain) collectTargetNotificationsLocked(prevTarget map[Target]bool, nextState State, now time.Time) ([]targetNotification, []chan struct{}) {
	var targetNotifs []targetNotification
	var waiters []chan struct{}
	seenTargets := make(map[Target]struct{}, len(d.targetHooks)+len(d.targetWaiters))
	for target := range d.targetHooks {
		seenTargets[target] = struct{}{}
	}
	for target := range d.targetWaiters {
		seenTargets[target] = struct{}{}
	}
	for target := range seenTargets {
		if prevTarget[target] || !d.targetSatisfiedLocked(target) {
			continue
		}
		for _, hook := range d.targetHooks[target] {
			targetNotifs = append(targetNotifs, targetNotification{
				fn:   hook,
				snap: TargetSnapshot{Domain: d.dnsDomain, Target: target, State: nextState, At: now, Generation: d.stateGeneration},
			})
		}
		waiters = append(waiters, d.targetWaiters[target]...)
		delete(d.targetWaiters, target)
	}
	return targetNotifs, waiters
}

func (d *Domain) collectStoppedWaitersLocked(waiters []chan struct{}) []chan struct{} {
	if !d.stateStopped {
		return waiters
	}
	for target, pending := range d.targetWaiters {
		waiters = append(waiters, pending...)
		delete(d.targetWaiters, target)
	}
	return waiters
}

func (d *Domain) applyStateSignalLocked(state State) {
	if !d.stateStopped && state != StateCreated && state != StateStopped {
		if d.startupMilestones == nil {
			d.startupMilestones = make(map[State]time.Time)
		}
		if _, recorded := d.startupMilestones[state]; !recorded {
			d.startupMilestones[state] = time.Now().UTC()
		}
	}
	switch state {
	case StateStopped:
		if !d.stateStopped {
			d.stateGeneration++
		}
		d.stateStopped = true
	case StateDCRouterReady:
		d.stateDCRouter = true
	case StateDNSReady:
		d.stateDNS = true
	case StateDiscovered:
		d.stateDiscover = true
	case StateKRBOnline:
		d.stateKRB = true
	case StateLDAPOnline:
		d.stateLDAP = true
	case StateCreated, StateOnline:
		// Neither state directly changes a readiness flag.
	}
}

func (d *Domain) deriveStateLocked() State {
	if d.stateStopped {
		return StateStopped
	}
	if d.stateLDAP && (d.stateDNS || d.stateKRB) {
		return StateOnline
	}
	if d.stateLDAP {
		return StateLDAPOnline
	}
	if d.stateKRB {
		return StateKRBOnline
	}
	if d.stateDiscover {
		return StateDiscovered
	}
	if d.stateDNS {
		return StateDNSReady
	}
	if d.stateDCRouter {
		return StateDCRouterReady
	}
	return StateCreated
}

func (d *Domain) targetSatisfiedLocked(target Target) bool {
	if d.stateStopped {
		return false
	}
	switch target {
	case TargetDNSOnline:
		return d.stateDNS
	case TargetKRBOnline:
		return d.stateKRB
	case TargetLDAPOnline:
		return d.stateLDAP
	case TargetOnline:
		return d.stateLDAP && (d.stateDNS || d.stateKRB)
	default:
		return false
	}
}

func (d *Domain) dispatchHook(generation uint64, stopped bool, callback func()) {
	d.stateMu.Lock()
	if d.hookSlots == nil {
		d.hookSlots = make(chan struct{}, 4)
	}
	slots := d.hookSlots
	select {
	case slots <- struct{}{}:
	default:
		d.hookDropped++
		d.stateMu.Unlock()
		return
	}
	d.stateMu.Unlock()
	go func() {
		defer func() { <-slots }()
		d.stateMu.RLock()
		valid := generation == d.stateGeneration && (!d.stateStopped || stopped)
		d.stateMu.RUnlock()
		if valid {
			callback()
		}
	}()
}

// RuntimeHealth returns the recorded health for role, or an unknown snapshot
// if none has been recorded. A stopped generation reports stopped health.
func (d *Domain) RuntimeHealth(role dcrouter.DCRole) dcrouter.HealthSnapshot {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	if d.stateStopped {
		return dcrouter.HealthSnapshot{Role: role, Status: dcrouter.HealthStopped, Generation: d.stateGeneration, At: d.stateAt}
	}

	if snapshot, ok := d.runtimeHealth[role]; ok {
		return snapshot
	}
	return dcrouter.HealthSnapshot{Role: role, Status: dcrouter.HealthUnknown, Generation: d.stateGeneration}
}

// ProxyRuntimeHealth observes only the immutable generation's actual routes,
// even when runtime discovery has already moved to another controller.
func (d *Domain) ProxyRuntimeHealth(role dcrouter.DCRole) dcrouter.HealthSnapshot {
	if d.State() == StateStopped {
		return d.RuntimeHealth(role)
	}
	if d.cfg.FollowDiscovery || role == dcrouter.DCRoleLDAP {
		return d.RuntimeHealth(role)
	}
	result := dcrouter.HealthSnapshot{Role: role, Status: dcrouter.HealthUnavailable}
	live := d.cfg.Routing.GetDomainRouter(d.dnsDomain)
	healthy, failed := false, false
	for _, controller := range d.getDCsForRole(role) {
		state := live.Health(controller.FQDN, role)
		for _, address := range controller.IPs {
			alias := live.Health(address.String(), role)
			if alias.Revision > state.Revision {
				state = alias
			}
		}
		healthy = healthy || state.Status == dcrouter.HealthHealthy
		failed = failed || state.Status == dcrouter.HealthUnavailable || state.Status == dcrouter.HealthDegraded
		if state.At.After(result.At) {
			result.At, result.Reason = state.At, state.Reason
		}
	}
	switch {
	case healthy && failed:
		result.Status = dcrouter.HealthDegraded
	case healthy:
		result.Status = dcrouter.HealthHealthy
	}
	return result
}

// StartupMilestones returns a copy of the first recorded timestamp for each
// startup signal, which can be recorded without a matching state transition.
func (d *Domain) StartupMilestones() map[State]time.Time {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	milestones := make(map[State]time.Time, len(d.startupMilestones))
	maps.Copy(milestones, d.startupMilestones)
	return milestones
}

func (d *Domain) bindRuntimeHealth() {
	d.stateMu.RLock()
	generation := d.stateGeneration
	d.stateMu.RUnlock()
	d.unsubHealth = d.router.OnHealth(func(event dcrouter.HealthSnapshot) {
		d.applyRuntimeHealth(generation, d.serviceHealth(event.Role))
	})
}

func (d *Domain) serviceHealth(role dcrouter.DCRole) dcrouter.HealthSnapshot {
	if d.cfg.FollowDiscovery {
		return d.router.RouteHealth(role)
	}
	return d.router.ServiceHealth(role)
}

func (d *Domain) applyRuntimeHealth(generation uint64, snapshot dcrouter.HealthSnapshot) {
	snapshot = d.reconcileLDAPRuntimeHealth(snapshot)
	d.updateState(StateCreated, func() bool {
		return d.recordRuntimeHealthLocked(generation, snapshot)
	})
}

func (d *Domain) reconcileLDAPRuntimeHealth(snapshot dcrouter.HealthSnapshot) dcrouter.HealthSnapshot {
	ldapOnline := snapshot.Role == dcrouter.DCRoleLDAP &&
		(snapshot.Status == dcrouter.HealthHealthy || snapshot.Status == dcrouter.HealthDegraded)
	if ldapOnline && !d.hasConnectedLDAPClient() {
		snapshot.Status = dcrouter.HealthUnavailable
		if snapshot.Reason == dcrouter.FailureNone {
			snapshot.Reason = dcrouter.FailureUnavailable
		}
	}
	return snapshot
}

func (d *Domain) recordRuntimeHealthLocked(generation uint64, snapshot dcrouter.HealthSnapshot) bool {
	if d.stateStopped || generation != d.stateGeneration {
		return false
	}
	if d.runtimeHealth == nil {
		d.runtimeHealth = make(map[dcrouter.DCRole]dcrouter.HealthSnapshot)
	}
	if previous, ok := d.runtimeHealth[snapshot.Role]; ok && previous.Revision > snapshot.Revision {
		return false
	}
	d.runtimeHealth[snapshot.Role] = snapshot
	online := snapshot.Status == dcrouter.HealthHealthy || snapshot.Status == dcrouter.HealthDegraded
	switch snapshot.Role {
	case dcrouter.DCRoleDNS:
		d.stateDNS = online
	case dcrouter.DCRoleKRB:
		d.stateKRB = online
	case dcrouter.DCRoleLDAP:
		d.stateLDAP = online
	case dcrouter.DCRoleNTP, dcrouter.DCRoleReadOnly, dcrouter.DCRoleFSMO:
		// Only DNS, Kerberos, and LDAP set readiness flags.
	}
	return true
}

func (d *Domain) hasConnectedLDAPClient() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, client := range d.dcClients {
		if client != nil {
			return true
		}
	}
	return false
}
