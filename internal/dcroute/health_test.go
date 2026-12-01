package dcroute

import (
	"context"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestHealthBackoffProbeRecoveryAndGeneration(t *testing.T) {
	router := NewRouter()
	now := time.Unix(100, 0)
	router.healthClock = func() time.Time { return now }
	router.healthJitter = func() float64 { return .5 }
	attempt, ok := router.BeginAttempt("dc.test", DCRoleLDAP)
	if !ok {
		t.Fatal("initial attempt refused")
	}
	router.FinishAttempt(attempt, syscall.ECONNRESET)
	if _, admitted := router.BeginAttempt("dc.test", DCRoleLDAP); admitted {
		t.Fatal("backoff bypassed")
	}
	now = now.Add(250 * time.Millisecond)
	probe, ok := router.BeginAttempt("dc.test", DCRoleLDAP)
	if !ok {
		t.Fatal("probe refused")
	}
	if _, admitted := router.BeginAttempt("dc.test", DCRoleLDAP); admitted {
		t.Fatal("concurrent probe admitted")
	}
	router.FinishAttempt(probe, nil)
	if router.Health("dc.test", DCRoleLDAP).Status != HealthDegraded {
		t.Fatal("recovered without hysteresis")
	}
	probe, ok = router.BeginAttempt("dc.test", DCRoleLDAP)
	if !ok {
		t.Fatal("second probe refused")
	}
	router.FinishAttempt(probe, nil)
	if router.Health("dc.test", DCRoleLDAP).Status != HealthHealthy {
		t.Fatal("did not recover")
	}
	router.mu.Lock()
	router.invalidateHealthLocked("dc.test")
	router.mu.Unlock()
	router.FinishAttempt(probe, syscall.ECONNRESET)
	if router.Health("dc.test", DCRoleLDAP).Status != HealthUnknown {
		t.Fatal("stale event changed replacement")
	}
}

func TestDiscoveryIsCoalescedAndCancelingWaiterDoesNotPoisonIt(t *testing.T) {
	router := NewRouter()
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	fn := func(ctx context.Context) error {
		calls.Add(1)
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	first := make(chan error, 1)
	go func() { first <- router.discover(context.Background(), fn) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("discovery not started")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := router.discover(ctx, fn); err != context.Canceled { //nolint:errorlint // Require the cancellation sentinel itself, not a wrapped error.
		t.Fatalf("canceled waiter: %v", err)
	}
	var workers sync.WaitGroup
	for index := 0; index < 32; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := router.discover(context.Background(), fn); err != nil {
				t.Error(err)
			}
		}()
	}
	close(release)
	workers.Wait()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("discoveries=%d", calls.Load())
	}
}

func TestHealthBackoffIsBoundedAndServiceSpecific(t *testing.T) {
	router := NewRouter()
	now := time.Unix(100, 0)
	router.healthClock = func() time.Time { return now }
	router.healthJitter = func() float64 { return 1 }
	for index := 0; index < 16; index++ {
		attempt, ok := router.BeginAttempt("dc.test", DCRoleLDAP)
		if !ok {
			t.Fatal("probe not admitted")
		}
		router.FinishAttempt(attempt, syscall.ECONNRESET)
		next := router.Health("dc.test", DCRoleLDAP).NextProbe
		if next.Sub(now) > 30*time.Second {
			t.Fatal("backoff exceeded cap")
		}
		now = next
	}
	attempt, ok := router.BeginAttempt("dc.test", DCRoleKRB)
	if !ok {
		t.Fatal("LDAP failure blocked KRB")
	}
	router.FinishAttempt(attempt, nil)
	if router.ServiceHealth(DCRoleLDAP).Status != HealthUnavailable || router.ServiceHealth(DCRoleKRB).Status != HealthHealthy {
		t.Fatal("service health conflated")
	}
}

func TestLateOutcomeCannotOverrideNewerHealth(t *testing.T) {
	router := NewRouter()
	old, _ := router.BeginAttempt("dc.test", DCRoleLDAP)
	newer, _ := router.BeginAttempt("dc.test", DCRoleLDAP)
	router.FinishAttempt(newer, syscall.ECONNRESET)
	router.FinishAttempt(old, nil)
	if router.Health("dc.test", DCRoleLDAP).Status != HealthUnavailable {
		t.Fatal("late success overrode newer failure")
	}
}

func TestHealthSiteAndSRVOrdering(t *testing.T) {
	router := NewRouter()
	router.srvDraw = func(int) int { return 0 }
	router.mu.Lock()
	for _, fixture := range []struct {
		host string
		pref srvPreference
	}{
		{host: "low.test", pref: srvPreference{priority: 20, weight: 100}},
		{host: "weighted.test", pref: srvPreference{priority: 10, weight: 20}},
		{host: "remote.test", pref: srvPreference{priority: 10, weight: 1}},
	} {
		entry := router._ensureEntry(fixture.host)
		entry.dc.Roles = DCRoleLDAP
		entry.preferences = map[DCRole]srvPreference{DCRoleLDAP: fixture.pref}
		entry.localSite = fixture.host != "remote.test"
	}
	router.mu.Unlock()
	if got := router.GetAllDCsWithRole(DCRoleLDAP); got[0].FQDN != "weighted.test" {
		t.Fatalf("SRV/site ordering: %v", got)
	}
	attempt, _ := router.BeginAttempt("remote.test", DCRoleLDAP)
	router.FinishAttempt(attempt, nil)
	attempt, _ = router.BeginAttempt("weighted.test", DCRoleLDAP)
	router.FinishAttempt(attempt, syscall.ECONNRESET)
	if got, _ := router.GetDCWithRole(DCRoleLDAP); got.FQDN != "remote.test" {
		t.Fatalf("healthy remote DC not preferred: %v", got)
	}
}

func TestSRVWeightIsRelativeNotPermanentPinning(t *testing.T) {
	router := NewRouter()
	for _, fixture := range []struct {
		host   string
		weight uint16
	}{
		{host: "heavy.test", weight: 20},
		{host: "light.test", weight: 1},
	} {
		entry := router._ensureEntry(fixture.host)
		entry.dc.Roles = DCRoleLDAP
		entry.preferences = map[DCRole]srvPreference{DCRoleLDAP: {weight: fixture.weight}}
	}
	router.srvDraw = func(int) int { return 0 }
	if got, _ := router.GetDCWithRole(DCRoleLDAP); got.FQDN != "heavy.test" {
		t.Fatal("weighted first interval lost")
	}
	router.srvDraw = func(total int) int { return total - 1 }
	if got, _ := router.GetDCWithRole(DCRoleLDAP); got.FQDN != "light.test" {
		t.Fatal("lower-weight candidate permanently excluded")
	}
}

func TestAgedCandidateRequiresSingleRevalidationProbe(t *testing.T) {
	router := NewRouter()
	now := time.Unix(100, 0)
	router.healthClock = func() time.Time { return now }
	entry := router._ensureEntry("dc.test")
	entry.seenAt = now
	attempt, _ := router.BeginAttempt("dc.test", DCRoleLDAP)
	router.FinishAttempt(attempt, nil)
	now = now.Add(16 * time.Minute)
	entry.seenAt = now
	probe, ok := router.BeginAttempt("dc.test", DCRoleLDAP)
	if !ok || !probe.probe {
		t.Fatal("aged candidate not revalidated")
	}
	if _, ok := router.BeginAttempt("dc.test", DCRoleLDAP); ok {
		t.Fatal("aged concurrent probe admitted")
	}
	router.FinishAttempt(probe, nil)
	if router.Health("dc.test", DCRoleLDAP).Status != HealthHealthy {
		t.Fatal("revalidation did not recover")
	}
}
