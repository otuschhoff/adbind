package netutil

import (
	"context"
	"errors"
	"testing"
)

func TestWorkWaitContextStopsAdmissionAndHonorsCancellation(t *testing.T) {
	work := NewWork(Limits{})
	if !work.Acquire(1) {
		t.Fatal("fixture admission")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := work.WaitContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if work.Acquire(1) {
		t.Fatal("shutdown admitted work")
	}
	work.Release(1)
	if err := work.WaitContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	//lint:ignore SA1012 Verify explicit nil-context refusal at the shutdown boundary.
	if err := work.WaitContext(nil); err == nil { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal("nil shutdown context")
	}
}
