package dcroute

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"
)

func TestDiscoveryCancellationDoesNotEstablishRetryCooldown(t *testing.T) {
	r := NewRouter()
	ctx, cancel := context.WithCancel(t.Context())
	var calls int
	err := r.Discover(ctx, func(ctx context.Context) error {
		calls++
		cancel()
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled discovery=%v", err)
	}

	if err := r.Discover(t.Context(), func(context.Context) error { calls++; return nil }); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || r.discoveryErr != nil || r.discoveryNext.IsZero() {
		t.Fatalf("cancelled generation poisoned retry: calls=%d next=%v err=%v", calls, r.discoveryNext, r.discoveryErr)
	}
}

func TestHealthHooksRejectLateGenerationsAndUnsubscribe(t *testing.T) {
	r := NewRouter()
	now := time.Unix(100, 0)
	r.healthClock = func() time.Time { return now }
	r.healthJitter = func() float64 { return .5 }
	var snapshots []HealthSnapshot
	unsubscribe := r.OnHealth(func(snapshot HealthSnapshot) {
		if current := r.Health(snapshot.Host, snapshot.Role); current != snapshot {
			t.Error("hook did not observe published health")
		}
		snapshots = append(snapshots, snapshot)
	})
	r.OnHealth(nil)()
	attempt, _ := r.BeginAttempt("DC.TEST.", DCRoleLDAP)
	r.FinishAttempt(attempt, syscall.ECONNRESET)
	now = r.Health("dc.test", DCRoleLDAP).NextProbe
	probe, admitted := r.BeginAttempt("dc.test", DCRoleLDAP)
	if !admitted || !probe.probe {
		t.Fatal("recovery probe not admitted")
	}
	r.FinishAttempt(probe, context.Canceled)
	if _, admitted := r.BeginAttempt("dc.test", DCRoleLDAP); !admitted {
		t.Fatal("cancelled probe retained admission")
	}
	r.mu.Lock()
	r.invalidateHealthLocked("dc.test")
	r.mu.Unlock()
	r.FinishAttempt(probe, nil)
	if len(snapshots) != 1 || r.Health("dc.test", DCRoleLDAP).Status != HealthUnknown {
		t.Fatal("cancelled/stale outcomes published health")
	}
	unsubscribe()
	unsubscribe()
	fresh, _ := r.BeginAttempt("dc.test", DCRoleLDAP)
	r.FinishAttempt(fresh, nil)
	if len(snapshots) != 1 {
		t.Fatal("unsubscribed observer was invoked")
	}
}
