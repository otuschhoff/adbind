package domain

import (
	"context"
	"testing"
	"time"
)

func newTestDomain(t *testing.T) *Domain {
	t.Helper()
	d, err := New(Config{
		DNSDomain:          "example.local",
		KerberosKeytab:     "/tmp/test.keytab",
		KerberosPrincipal:  "host/example.local@EXAMPLE.LOCAL",
		PollInterval:       time.Second,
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
