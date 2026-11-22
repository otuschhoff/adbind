//go:build linux

package automount

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
)

func TestWorkerRealPublicationPreservesUnitsThroughOutageDisableAndSourceRestart(t *testing.T) {
	r, _, paths := lifecycleFixture(t)
	deps := r.deps
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := readerConfig(t, "")
	var outage atomic.Bool
	open := func(ctx context.Context) (WorkerBackend, error) {
		return openReconcilerPaths(ctx, deps, paths)
	}
	borrow := func(context.Context) (*CycleLease, error) {
		if outage.Load() {
			return nil, errors.New("synthetic directory outage")
		}
		s := fixtureSession(1)
		return &CycleLease{
			Config: cfg, Revision: 1, Context: t.Context(),
			Borrow: func(context.Context) (Session, error) { return s, nil }, Close: func() {},
			Publish: func(ctx context.Context, apply func(context.Context) error) error { return apply(ctx) },
		}, nil
	}
	w, err := StartWorker(t.Context(), WorkerDependencies{Open: open, Borrow: borrow, Changes: func() <-chan struct{} { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := w.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	first := awaitWorker(t, w, func(s WorkerStatus) bool { return s.Publications == 1 && !s.LastSuccess.IsZero() })
	before := treeDigest(t, paths.root)
	outage.Store(true)
	w.Retry()
	failed := awaitWorker(t, w, func(s WorkerStatus) bool { return s.Failures != 0 })
	if failed.AppliedHash != first.AppliedHash || failed.Publications != 1 || failed.Reloads != 1 {
		t.Fatal("outage changed applied identity or lifecycle counters", failed)
	}
	if workerCloseErr := w.Close(t.Context()); workerCloseErr != nil {
		t.Fatal(workerCloseErr)
	}
	if !slices.Equal(before, treeDigest(t, paths.root)) {
		t.Fatal("outage/shutdown removed or rewrote units")
	}
	// Disabled startup never opens an automount owner. Starting a new enabled
	// source must validate it before it may replace this preserved generation.
	cfg = cfg.Snapshot()
	if cfg == nil {
		t.Fatal("missing configuration snapshot")
	}
	cfg.AutomountSync.BaseDN = "OU=Other,DC=example,DC=test"
	outage.Store(false)
	restarted, err := StartWorker(t.Context(), WorkerDependencies{Open: open, Borrow: borrow, Changes: func() <-chan struct{} { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := restarted.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	status := awaitWorker(t, restarted, func(s WorkerStatus) bool { return s.Failures != 0 })
	if status.AppliedHash != first.AppliedHash || status.Publications != 0 || status.Reloads != 0 {
		t.Fatal("unvalidated replacement source changed old generation", status)
	}
	if err := restarted.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, treeDigest(t, paths.root)) {
		t.Fatal("source restart rewrote preserved generation")
	}
}
