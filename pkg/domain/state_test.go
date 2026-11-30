package domain

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func newTestDomain(t *testing.T) *Domain {
	t.Helper()
	d, err := New(nil, Config{
		DNSDomain:         "example.local",
		KerberosKeytab:    "/tmp/test.keytab",
		KerberosPrincipal: "host/example.local@EXAMPLE.LOCAL",
		PollInterval:      time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return d
}

func TestStateTransitionsAndHooks(t *testing.T) {
	d := newTestDomain(t)

	stateCh := make(chan StateSnapshot, 1)
	targetCh := make(chan TargetSnapshot, 1)

	_ = d.OnState(StateLDAPOnline, func(s StateSnapshot) {
		stateCh <- s
	})
	_ = d.OnTarget(TargetLDAPOnline, func(s TargetSnapshot) {
		targetCh <- s
	})

	d.setState(StateDCRouterReady)
	select {
	case <-stateCh:
		t.Fatal("state hook fired too early")
	default:
	}

	d.setState(StateLDAPOnline)

	select {
	case snap := <-stateCh:
		if snap.State != StateLDAPOnline {
			t.Fatalf("state hook state = %v, want %v", snap.State, StateLDAPOnline)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for state hook")
	}

	select {
	case snap := <-targetCh:
		if snap.Target != TargetLDAPOnline {
			t.Fatalf("target hook target = %v, want %v", snap.Target, TargetLDAPOnline)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for target hook")
	}

	d.setState(StateOnline)
	select {
	case <-stateCh:
		t.Fatal("state hook fired again on later transition")
	default:
	}
	select {
	case <-targetCh:
		t.Fatal("target hook fired again on later transition")
	default:
	}
}

func TestWaitForTargetLDAPOnline(t *testing.T) {
	d := newTestDomain(t)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		d.setState(StateLDAPOnline)
		done <- nil
	}()

	if err := d.WaitFor(ctx, TargetLDAPOnline); err != nil {
		t.Fatalf("WaitFor(TargetLDAPOnline) error = %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("transition goroutine error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for transition goroutine")
	}
}

func TestTargetHooksEmitCorrectTargets(t *testing.T) {
	d := newTestDomain(t)

	dnsCh := make(chan TargetSnapshot, 1)
	krbCh := make(chan TargetSnapshot, 1)

	_ = d.OnTarget(TargetDNSOnline, func(s TargetSnapshot) {
		dnsCh <- s
	})
	_ = d.OnTarget(TargetKRBOnline, func(s TargetSnapshot) {
		krbCh <- s
	})

	d.setState(StateDNSReady)

	select {
	case snap := <-dnsCh:
		if snap.Target != TargetDNSOnline {
			t.Fatalf("dns target hook target = %v, want %v", snap.Target, TargetDNSOnline)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for dns target hook")
	}

	select {
	case <-krbCh:
		t.Fatal("krb target hook fired before krb-online state")
	default:
	}

	d.setState(StateKRBOnline)

	select {
	case snap := <-krbCh:
		if snap.Target != TargetKRBOnline {
			t.Fatalf("krb target hook target = %v, want %v", snap.Target, TargetKRBOnline)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for krb target hook")
	}
}

func TestWaitForTargetKRBOnline(t *testing.T) {
	d := newTestDomain(t)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	go func() {
		time.Sleep(50 * time.Millisecond)
		d.setState(StateKRBOnline)
	}()

	if err := d.WaitFor(ctx, TargetKRBOnline); err != nil {
		t.Fatalf("WaitFor(TargetKRBOnline) error = %v", err)
	}
}

func TestDNSAndKRBOnlineHelpers(t *testing.T) {
	d := newTestDomain(t)
	if d.DNSOnline() {
		t.Fatal("DNSOnline() should be false before DNSReady")
	}
	if d.KRBOnline() {
		t.Fatal("KRBOnline() should be false before KRBOnline state")
	}

	d.setState(StateDNSReady)
	if !d.DNSOnline() {
		t.Fatal("DNSOnline() should be true after DNSReady")
	}
	if d.KRBOnline() {
		t.Fatal("KRBOnline() should still be false after DNSReady")
	}

	d.setState(StateKRBOnline)
	if !d.KRBOnline() {
		t.Fatal("KRBOnline() should be true after KRBOnline")
	}
}

func TestEnsureDNSFastPathWhenAlreadyOnline(t *testing.T) {
	d := newTestDomain(t)
	d.setState(StateDNSReady)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := d.EnsureDNS(ctx); err != nil {
		t.Fatalf("EnsureDNS() fast-path error = %v", err)
	}
}

func TestEnsureDNSRespectsCanceledContextWhenOffline(t *testing.T) {
	d := newTestDomain(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := d.EnsureDNS(ctx)
	if err == nil {
		t.Fatal("EnsureDNS() expected context cancellation error, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("EnsureDNS() error = %v, want %v", err, context.Canceled)
	}
}

func TestEnsureKRBFastPathWhenAlreadyOnline(t *testing.T) {
	d := newTestDomain(t)
	d.setState(StateKRBOnline)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := d.EnsureKRB(ctx); err != nil {
		t.Fatalf("EnsureKRB() fast-path error = %v", err)
	}
}

func TestEnsureKRBRespectsCanceledContextWhenOffline(t *testing.T) {
	d := newTestDomain(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := d.EnsureKRB(ctx)
	if err == nil {
		t.Fatal("EnsureKRB() expected context cancellation error, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("EnsureKRB() error = %v, want %v", err, context.Canceled)
	}
}

func awaitLDAPWaiter(t *testing.T, d *Domain) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		d.stateMu.RLock()
		count := len(d.targetWaiters[TargetLDAPOnline])
		d.stateMu.RUnlock()
		if count > 0 {
			return
		}
		runtime.Gosched()
	}
	t.Fatal("waiter not registered")
}

func TestRuntimeHealthDegradesRecoversAndRejectsOldGeneration(t *testing.T) {
	d := newTestDomain(t)
	d.dcClients["dc.test"] = &ldapclient.ADClient{}
	generation := d.StateSnapshot().Generation
	d.applyRuntimeHealth(generation, dcrouter.HealthSnapshot{Role: dcrouter.DCRoleLDAP, Status: dcrouter.HealthHealthy})
	if !d.targetSatisfiedLocked(TargetLDAPOnline) {
		t.Fatal("healthy LDAP not online")
	}
	d.applyRuntimeHealth(generation, dcrouter.HealthSnapshot{Role: dcrouter.DCRoleLDAP, Status: dcrouter.HealthUnavailable})
	if d.targetSatisfiedLocked(TargetLDAPOnline) {
		t.Fatal("failed LDAP remained online")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.WaitFor(ctx, TargetLDAPOnline) }()
	awaitLDAPWaiter(t, d)
	d.applyRuntimeHealth(generation, dcrouter.HealthSnapshot{Role: dcrouter.DCRoleLDAP, Status: dcrouter.HealthHealthy})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	d.setState(StateStopped)
	d.applyRuntimeHealth(generation, dcrouter.HealthSnapshot{Role: dcrouter.DCRoleLDAP, Status: dcrouter.HealthHealthy})
	if d.State() != StateStopped || d.RuntimeHealth(dcrouter.DCRoleLDAP).Status != dcrouter.HealthStopped {
		t.Fatal("old event revived stopped domain")
	}
	if !errors.Is(d.WaitFor(context.Background(), TargetLDAPOnline), ErrStopped) {
		t.Fatal("stopped waiter not rejected")
	}
}

func TestCanceledAndStoppedWaitersAreRemoved(t *testing.T) {
	d := newTestDomain(t)
	for index := 0; index < 100; index++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if !errors.Is(d.WaitFor(ctx, TargetLDAPOnline), context.Canceled) {
			t.Fatal("cancellation lost")
		}
	}
	if len(d.targetWaiters) != 0 {
		t.Fatal("canceled waiters retained")
	}
	done := make(chan error, 1)
	go func() { done <- d.WaitFor(context.Background(), TargetLDAPOnline) }()
	awaitLDAPWaiter(t, d)
	d.setState(StateStopped)
	select {
	case err := <-done:
		if !errors.Is(err, ErrStopped) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("stop did not wake waiter")
	}
	if len(d.targetWaiters) != 0 {
		t.Fatal("stopped waiters retained")
	}
}

func TestHookDispatchIsBounded(t *testing.T) {
	d := newTestDomain(t)
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	defer close(release)
	for index := 0; index < 12; index++ {
		d.OnState(StateLDAPOnline, func(StateSnapshot) { entered <- struct{}{}; <-release })
	}
	d.setState(StateLDAPOnline)
	for index := 0; index < 4; index++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("hook not entered")
		}
	}
	d.stateMu.RLock()
	dropped := d.hookDropped
	active := len(d.hookSlots)
	d.stateMu.RUnlock()
	if dropped != 8 || active != 4 {
		t.Fatalf("dropped=%d active=%d", dropped, active)
	}
}

func TestRuntimeRevisionAndStartupMilestonesAreIndependent(t *testing.T) {
	d := newTestDomain(t)
	d.setState(StateDNSReady)
	d.applyRuntimeHealth(0, dcrouter.HealthSnapshot{Role: dcrouter.DCRoleDNS, Status: dcrouter.HealthUnavailable, Revision: 2})
	d.applyRuntimeHealth(0, dcrouter.HealthSnapshot{Role: dcrouter.DCRoleDNS, Status: dcrouter.HealthHealthy, Revision: 1})
	if d.DNSOnline() || d.RuntimeHealth(dcrouter.DCRoleDNS).Status != dcrouter.HealthUnavailable {
		t.Fatal("old health revision revived DNS")
	}
	if d.StartupMilestones()[StateDNSReady].IsZero() {
		t.Fatal("startup milestone lost")
	}
	milestones := d.StartupMilestones()
	delete(milestones, StateDNSReady)
	if d.StartupMilestones()[StateDNSReady].IsZero() {
		t.Fatal("caller mutated milestone state")
	}
}
