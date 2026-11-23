package listeners

import (
	"context"
	"testing"
	"time"
)

func TestReadinessWithdrawnBeforeDrainCompletes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bound := &testBound{fail: make(chan error, 1), closeStarted: make(chan struct{}), closeRelease: make(chan struct{})}
	s, err := Start(ctx, []Endpoint{endpoint("tcp")}, func(context.Context, Endpoint) (Bound, error) { return bound, nil }, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(bound.closeRelease)
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	await(t, func() bool { return s.Snapshot().Readiness == "ready" })
	cancel()
	select {
	case <-bound.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("drain did not start")
	}
	health := s.Snapshot()
	if health.Readiness != "unavailable" || health.Endpoints[0].State != "draining" {
		t.Fatalf("readiness stayed positive while draining: %+v", health)
	}
}
