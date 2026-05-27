package domain

import (
	"context"
	"time"
)

type State int

type Target int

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

const (
	TargetDNSOnline Target = iota
	TargetKRBOnline
	TargetLDAPOnline
	TargetOnline
)

type StateSnapshot struct {
	Domain string
	State  State
	At     time.Time
}

type TargetSnapshot struct {
	Domain string
	Target Target
	State  State
	At     time.Time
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

func (d *Domain) State() State {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return d.state
}

func (d *Domain) StateSnapshot() StateSnapshot {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return StateSnapshot{Domain: d.dnsDomain, State: d.state, At: d.stateAt}
}

func (d *Domain) OnState(state State, fn func(StateSnapshot)) (unsubscribe func()) {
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

func (d *Domain) OnTarget(target Target, fn func(TargetSnapshot)) (unsubscribe func()) {
	if fn == nil {
		return func() {}
	}

	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if d.targetHooks[target] == nil {
		d.targetHooks[target] = make(map[uint64]func(TargetSnapshot))
	}
	id := d.nextHookID
	d.nextHookID++
	d.targetHooks[target][id] = fn
	if d.targetSatisfiedLocked(target) {
		snap := TargetSnapshot{Domain: d.dnsDomain, Target: target, State: d.state, At: d.stateAt}
		go fn(snap)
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

func (d *Domain) WaitFor(ctx context.Context, target Target) error {
	if ctx == nil {
		ctx = context.Background()
	}

	d.stateMu.Lock()
	if d.targetSatisfiedLocked(target) {
		d.stateMu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	d.targetWaiters[target] = append(d.targetWaiters[target], ch)
	d.stateMu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *Domain) setState(state State) {
	now := time.Now().UTC()

	d.stateMu.Lock()
	prevState := d.state
	if stateRank(state) <= stateRank(prevState) {
		d.stateMu.Unlock()
		return
	}
	d.state = state
	d.stateAt = now
	snap := StateSnapshot{Domain: d.dnsDomain, State: state, At: now}

	stateHooks := make([]func(StateSnapshot), 0)
	if hooks := d.stateHooks[state]; hooks != nil {
		for _, hook := range hooks {
			stateHooks = append(stateHooks, hook)
		}
	}

	targetCalls := make([]TargetSnapshot, 0)
	targetFns := make([]func(TargetSnapshot), 0)
	waiters := make([]chan struct{}, 0)
	seenTargets := make(map[Target]struct{})
	for target := range d.targetHooks {
		seenTargets[target] = struct{}{}
	}
	for target := range d.targetWaiters {
		seenTargets[target] = struct{}{}
	}
	for target := range seenTargets {
		if targetSatisfied(prevState, target) || !targetSatisfied(state, target) {
			continue
		}
		if hooks := d.targetHooks[target]; hooks != nil {
			for _, hook := range hooks {
				targetFns = append(targetFns, hook)
				targetCalls = append(targetCalls, TargetSnapshot{Domain: d.dnsDomain, Target: target, State: state, At: now})
			}
		}
		waiters = append(waiters, d.targetWaiters[target]...)
		delete(d.targetWaiters, target)
	}
	d.stateMu.Unlock()

	for _, hook := range stateHooks {
		go hook(snap)
	}
	for i, hook := range targetFns {
		snap := targetCalls[i]
		go hook(snap)
	}
	for _, ch := range waiters {
		close(ch)
	}
}

func (d *Domain) targetSatisfiedLocked(target Target) bool {
	return targetSatisfied(d.state, target)
}

func targetSatisfied(state State, target Target) bool {
	if state == StateStopped {
		return false
	}
	switch target {
	case TargetDNSOnline:
		return stateRank(state) >= stateRank(StateDNSReady)
	case TargetKRBOnline:
		return stateRank(state) >= stateRank(StateKRBOnline)
	case TargetLDAPOnline:
		return stateRank(state) >= stateRank(StateLDAPOnline)
	case TargetOnline:
		return stateRank(state) >= stateRank(StateOnline)
	default:
		return false
	}
}

func stateRank(state State) int {
	switch state {
	case StateCreated:
		return 0
	case StateDCRouterReady:
		return 1
	case StateDNSReady:
		return 2
	case StateDiscovered:
		return 3
	case StateKRBOnline:
		return 4
	case StateLDAPOnline:
		return 5
	case StateOnline:
		return 6
	case StateStopped:
		return 7
	default:
		return -1
	}
}
