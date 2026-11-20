//go:build linux

package automount

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

type workerBackendFixture struct {
	mu      sync.Mutex
	reader  *Reader
	applied [32]byte
	calls   int
	closed  bool
}

func (b *workerBackendFixture) SetReader(r *Reader) { b.mu.Lock(); defer b.mu.Unlock(); b.reader = r }

func (b *workerBackendFixture) Recover(context.Context) (ReconcileResult, error) {
	return ReconcileResult{State: "recovered"}, nil
}

func (b *workerBackendFixture) Reconcile(ctx context.Context, g *Generation, s *Snapshot, scheduled bool) (ReconcileResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ReconcileResult{}, err
	}
	b.calls++
	b.applied = g.Hash
	return ReconcileResult{
		State: "applied", DesiredHash: g.Hash, PublishedHash: g.Hash,
		DesiredSourceHash: g.SourceHash, PublishedSourceHash: g.SourceHash,
		DesiredPolicyHash: g.PolicyHash, PublishedPolicyHash: g.PolicyHash,
		Publications: 1, Reloads: 1,
		Observed: []UnitHealth{{Name: "srv-data.mount", ActiveState: "inactive"}, {Name: "srv-data.automount", ActiveState: "active"}},
	}, nil
}

func (b *workerBackendFixture) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	return nil
}

func awaitWorker(t *testing.T, w *Worker, match func(WorkerStatus) bool) WorkerStatus {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		s := w.Snapshot()
		if match(s) {
			return s
		}
		select {
		case <-deadline.C:
			t.Fatal("worker condition timed out", s)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestWorkerPromptSyncOutageRetryAndPreservationClose(t *testing.T) {
	cfg := readerConfig(t, "")
	b := &workerBackendFixture{}
	var outage atomic.Bool
	var closes atomic.Int32
	var latest atomic.Pointer[sessionFixture]
	w, err := StartWorker(t.Context(), WorkerDependencies{
		Open:    func(context.Context) (WorkerBackend, error) { return b, nil },
		Changes: func() <-chan struct{} { return nil },
		Borrow: func(ctx context.Context) (*CycleLease, error) {
			if outage.Load() {
				return nil, errors.New("private-credential-and-directory-diagnostic")
			}
			s := fixtureSession(1)
			latest.Store(s)
			return &CycleLease{
				Config: cfg, Revision: 1, Context: t.Context(),
				Borrow:  func(context.Context) (Session, error) { return s, nil },
				Close:   func() { closes.Add(1) },
				Publish: func(ctx context.Context, f func(context.Context) error) error { return f(ctx) },
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	first := awaitWorker(t, w, func(s WorkerStatus) bool { return s.Publications == 1 && !s.LastSuccess.IsZero() })
	if first.Maps != 2 || first.Units != 2 || first.Mounts.Inactive != 1 || first.Automounts.Active != 1 || first.AppliedHash != first.DesiredHash || latest.Load().closed.Load() != 1 || closes.Load() != 1 {
		t.Fatal("incomplete worker result", first)
	}
	outage.Store(true)
	w.Retry()
	failed := awaitWorker(t, w, func(s WorkerStatus) bool { return s.Failures == 1 })
	body, _ := json.Marshal(failed)
	if failed.AppliedHash != first.AppliedHash || failed.Publications != 1 || failed.Error != "sync_failed" || strings.Contains(string(body), "private-credential") ||
		failed.NextRetry.Sub(failed.LastAttempt) < 900*time.Millisecond || failed.NextRetry.Sub(failed.LastAttempt) > 2*time.Second {
		t.Fatal("outage lost state, leaked data or violated backoff", string(body))
	}
	outage.Store(false)
	w.Retry()
	awaitWorker(t, w, func(s WorkerStatus) bool { return s.Publications == 2 })
	if err := w.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.Snapshot().State != "stopped" || w.Snapshot().AppliedHash != first.AppliedHash {
		t.Fatal("close lost publication")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed || b.calls != 2 {
		t.Fatal("close mutated lifecycle", b.calls)
	}
}

func TestWorkerRotationCancelsObsoleteScanAndCoalescesRetries(t *testing.T) {
	cfg := readerConfig(t, "")
	b := &workerBackendFixture{}
	oldCtx, retire := context.WithCancel(t.Context())
	defer retire()
	var revision atomic.Uint64
	revision.Store(1)
	entered := make(chan struct{})
	var once sync.Once
	s := fixtureSession(1)
	s.hook = func(ctx context.Context, _ *ldap.SearchRequest, _ *ldap.SearchResult) (*ldap.SearchResult, error) {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		return nil, ctx.Err()
	}
	changed := make(chan struct{})
	w, err := StartWorker(t.Context(), WorkerDependencies{
		Open: func(context.Context) (WorkerBackend, error) { return b, nil },
		Changes: func() <-chan struct{} {
			if revision.Load() == 1 {
				return changed
			}
			return nil
		},
		Borrow: func(context.Context) (*CycleLease, error) {
			rev := revision.Load()
			session, ctx := Session(s), oldCtx
			if rev == 2 {
				session, ctx = fixtureSession(1), t.Context()
			}
			return &CycleLease{
				Config: cfg, Revision: rev, Context: ctx,
				Borrow: func(context.Context) (Session, error) { return session, nil }, Close: func() {},
				Publish: func(ctx context.Context, f func(context.Context) error) error {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return f(ctx)
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("initial scan not prompt")
	}
	for range 100 {
		w.Retry()
	}
	revision.Store(2)
	retire()
	close(changed)
	status := awaitWorker(t, w, func(s WorkerStatus) bool { return s.Generation == 2 && s.Publications >= 1 })
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.calls > 2 || s.closed.Load() != 1 || status.Failures == 0 {
		t.Fatal("obsolete scan published or retries were not coalesced", status, b.calls)
	}
}

func TestWorkerRejectsMissingAuthoritySynchronously(t *testing.T) {
	_, err := StartWorker(t.Context(), WorkerDependencies{
		Borrow:  func(context.Context) (*CycleLease, error) { t.Fatal("borrowed without authority"); return nil, nil },
		Changes: func() <-chan struct{} { return nil },
		Open:    func(context.Context) (WorkerBackend, error) { return nil, ErrPublisherBusy },
	})
	if !errors.Is(err, ErrPublisherBusy) {
		t.Fatal(err)
	}
}
