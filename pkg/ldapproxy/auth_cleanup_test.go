package ldapproxy

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestSuccessDoesNotWaitForLoserCleanupAndCreditRemainsHeld(t *testing.T) {
	a := authFixture(t, "race")
	a.policy.MaxConcurrent = 1
	release, ok := a.admit("caller")
	if !ok {
		t.Fatal("initial admission failed")
	}
	late := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-late:
		default:
			close(late)
		}
	})
	var calls atomic.Int32
	loser := bindCandidate{dc: "dc2", bind: func(context.Context, string, string, []byte) (readSession, error) {
		<-late
		return nil, context.Canceled
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	decision := a.race(ctx, "identity", "CN=user", []byte("fixture"),
		[]bindCandidate{candidateFixture("dc1", 50*time.Millisecond, 0, &calls), loser}, release)
	if decision.code != 0 || time.Since(start) > 250*time.Millisecond {
		t.Fatal("success waited for a losing worker")
	}
	if _, ok := a.admit("other"); ok || a.snapshot().Active != 1 {
		t.Fatal("cleanup released global admission early")
	}
	deadline := time.Now().Add(2 * time.Second)
	for a.snapshot().CleanupFailures == 0 {
		if time.Now().After(deadline) {
			t.Fatal("cleanup watchdog did not report the stalled adapter")
		}
		time.Sleep(time.Millisecond)
	}
	close(late)
	finishBind(t, decision)
	if a.snapshot().Active != 0 {
		t.Fatal("completed cleanup retained admission")
	}
}
