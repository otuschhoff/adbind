package automount

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
)

const (
	defaultWorkerInterval = 5 * time.Minute
	initialWorkerBackoff  = time.Second
	minWorkerRetryWait    = 10 * time.Millisecond
	workerJitterBase      = 0.9
	workerJitterSpan      = 0.2
)

// CycleLease pins the configuration revision and machine session provider for
// a cycle. Its context signals retirement; Publish gates mutation on the pinned
// revision, and Close releases the lease.
type CycleLease struct {
	Config   *config.Config
	Revision uint64
	Context  context.Context
	Borrow   BorrowSession
	Publish  func(context.Context, func(context.Context) error) error
	Close    func()
}

// WorkerBackend is the worker's publication boundary. The worker recovers
// before reconciling, supplies the current reader, and closes the backend
// on shutdown.
type WorkerBackend interface {
	SetReader(*Reader)
	Recover(context.Context) (ReconcileResult, error)
	Reconcile(context.Context, *Generation, *Snapshot, bool) (ReconcileResult, error)
	Close() error
}

// WorkerDependencies supplies cycle leases, configuration-change signals,
// the lifecycle backend, and additional paths excluded from publication.
type WorkerDependencies struct {
	Borrow         func(context.Context) (*CycleLease, error)
	Changes        func() <-chan struct{}
	Open           func(context.Context) (WorkerBackend, error)
	ProtectedPaths []string
}

// HealthCounts summarizes systemd state and queued jobs for observed units.
// Mount and automount counts are tracked separately.
type HealthCounts struct {
	Active        int `json:"active"`
	Inactive      int `json:"inactive"`
	Failed        int `json:"failed"`
	Transitioning int `json:"transitioning"`
	Jobs          int `json:"jobs"`
}

// WorkerStatus reports the latest attempt, desired and applied generations,
// retry timing, and observed unit health.
type WorkerStatus struct {
	Enabled                    bool         `json:"enabled"`
	State                      string       `json:"state"`
	Generation                 uint64       `json:"generation"`
	DesiredHash                string       `json:"desired_hash,omitempty"`
	AppliedHash                string       `json:"applied_hash,omitempty"`
	DesiredSourceHash          string       `json:"desired_source_hash,omitempty"`
	AppliedSourceHash          string       `json:"applied_source_hash,omitempty"`
	DesiredPolicyHash          string       `json:"desired_policy_hash,omitempty"`
	AppliedPolicyHash          string       `json:"applied_policy_hash,omitempty"`
	LastAttempt                time.Time    `json:"last_attempt"`
	LastSuccess                time.Time    `json:"last_success"`
	NextRetry                  time.Time    `json:"next_retry"`
	SuccessAgeSeconds          float64      `json:"success_age_seconds"`
	Maps                       int          `json:"maps"`
	Entries                    int          `json:"entries"`
	Unreferenced               int          `json:"unreferenced"`
	Units                      int          `json:"units"`
	Changed                    int          `json:"changed_units"`
	Pending                    int          `json:"pending_targets"`
	Attempts                   uint64       `json:"attempts"`
	Failures                   uint64       `json:"failures"`
	Publications               uint64       `json:"publications"`
	Reloads                    uint64       `json:"reloads"`
	LastDurationSeconds        float64      `json:"last_duration_seconds"`
	PublicationDurationSeconds float64      `json:"publication_duration_seconds"`
	ReloadDurationSeconds      float64      `json:"reload_duration_seconds"`
	Mounts                     HealthCounts `json:"mounts"`
	Automounts                 HealthCounts `json:"automounts"`
	Error                      string       `json:"error,omitempty"`
	RecoveryRequired           bool         `json:"recovery_required"`
}

// Worker owns the background synchronization loop and its publication backend.
// It serializes recovery and reconciliation across refresh cycles.
type Worker struct {
	mu       sync.Mutex
	status   WorkerStatus
	cancel   context.CancelFunc
	done     chan struct{}
	retry    chan struct{}
	deps     WorkerDependencies
	closeErr error
}

// StartWorker acquires publication authority synchronously; directory outages
// remain background degradation, never listener admission failures.
func StartWorker(ctx context.Context, deps WorkerDependencies) (*Worker, error) {
	if ctx == nil || deps.Borrow == nil || deps.Changes == nil || deps.Open == nil {
		return nil, errors.New("automount worker requires lifecycle, leases and publication dependencies")
	}
	ctx, cancel := context.WithCancel(ctx)
	backend, err := deps.Open(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	if backend == nil {
		cancel()
		return nil, errors.New("automount worker backend is missing")
	}
	deps.ProtectedPaths = slices.Clone(deps.ProtectedPaths)
	w := &Worker{
		cancel: cancel, done: make(chan struct{}), retry: make(chan struct{}, 1), deps: deps,
		status: WorkerStatus{Enabled: true, State: "initializing"},
	}
	go w.run(ctx, backend)
	return w, nil
}

// Snapshot returns a synchronized copy of the current status, computing
// success age at the time of the call. A nil or unstarted Worker reports stopped.
func (w *Worker) Snapshot() WorkerStatus {
	if w == nil || w.done == nil {
		return WorkerStatus{State: "stopped"}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.status
	if !s.LastSuccess.IsZero() {
		s.SuccessAgeSeconds = time.Since(s.LastSuccess).Seconds()
	}
	return s
}

// Retry queues an unscheduled refresh without blocking. Multiple pending
// requests coalesce and do not count as scheduled removal confirmations.
func (w *Worker) Retry() {
	if w == nil || w.retry == nil {
		return
	}
	select {
	case w.retry <- struct{}{}:
	default:
	}
}

// Close cancels the worker and waits for the backend close result. If ctx
// expires, it stops waiting without reversing the cancellation. A nil or
// unstarted Worker is a no-op.
func (w *Worker) Close(ctx context.Context) error {
	if w == nil || w.done == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("automount shutdown context is required")
	}
	if w.cancel != nil {
		w.cancel()
	}
	select {
	case <-w.done:
		return w.closeErr
	default:
	}
	select {
	case <-w.done:
		return w.closeErr
	case <-ctx.Done():
		return fmt.Errorf("wait for automount worker shutdown: %w", ctx.Err())
	}
}

type heldSession struct{ Session }

// Reader closes its scan lease; the worker retains the actual credential pin
// through compilation and publication.
func (s heldSession) Close() {}

type workerCycle struct {
	reader    *Reader
	revision  uint64
	session   Session
	interval  time.Duration
	recovered bool
}

func (w *Worker) run(ctx context.Context, backend WorkerBackend) {
	defer close(w.done)
	defer func() {
		w.closeErr = closeWorkerBackend(backend)
		w.mu.Lock()
		w.status.State = "stopped"
		w.status.NextRetry = time.Time{}
		if w.closeErr != nil {
			w.status.Error = "close_failed"
		}
		w.mu.Unlock()
	}()
	cycle := workerCycle{interval: defaultWorkerInterval}
	backoff := initialWorkerBackoff
	scheduled := true
	for ctx.Err() == nil {
		changes := readWorkerChangesSafe(w.deps.Changes)
		started := time.Now()
		w.mu.Lock()
		w.status.Attempts++
		w.status.LastAttempt, w.status.NextRetry = started, time.Time{}
		w.status.State, w.status.Error = "syncing", ""
		w.mu.Unlock()
		result, err := w.runCycleSafe(ctx, backend, &cycle, scheduled)
		w.record(result)
		wait := w.scheduleRetry(started, result, err, cycle.reader, cycle.interval, &backoff)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-timer.C:
			scheduled = true
		case <-changes:
			scheduled = false
		case <-w.retry:
			scheduled = false
		}
		timer.Stop()
	}
}

//nolint:nonamedreturns // Recover a panic from the changes callback.
func readWorkerChangesSafe(fn func() <-chan struct{}) (ch <-chan struct{}) {
	if fn == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			ch = nil
		}
	}()
	return fn()
}

func closeWorkerBackend(backend WorkerBackend) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("automount worker backend close panicked: %v", recovered)
		}
	}()
	return backend.Close() //nolint:wrapcheck // Preserve backend close error unchanged.
}

func (w *Worker) runCycleSafe(ctx context.Context, backend WorkerBackend, cycle *workerCycle, scheduled bool) (ReconcileResult, error) {
	var result ReconcileResult
	var err error
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = fmt.Errorf("automount worker cycle panicked: %v", recovered)
			}
		}()
		result, err = w.runCycle(ctx, backend, cycle, scheduled)
	}()
	return result, err
}

func (w *Worker) runCycle(ctx context.Context, backend WorkerBackend, cycle *workerCycle, scheduled bool) (ReconcileResult, error) {
	ctx, cancel := context.WithTimeout(ctx, CycleTimeout+LifecycleTimeout)
	defer cancel()
	if !cycle.recovered {
		result, err := backend.Recover(ctx)
		if err != nil {
			return result, &operationError{"recover worker publication", err}
		}
		cycle.recovered = !result.RecoveryRequired
		w.record(result)
	}
	lease, err := w.deps.Borrow(ctx)
	if err != nil {
		return ReconcileResult{}, err
	}
	if !validCycleLease(lease) {
		if lease != nil && lease.Close != nil {
			lease.Close()
		}
		return ReconcileResult{}, ErrSession
	}
	defer lease.Close()
	stop := context.AfterFunc(lease.Context, cancel)
	defer stop()
	if lease.Context.Err() != nil {
		return ReconcileResult{}, ErrSession
	}
	return w.reconcileCycle(ctx, backend, cycle, lease, scheduled)
}

func validCycleLease(lease *CycleLease) bool {
	return lease != nil && lease.Context != nil && lease.Config != nil && lease.Borrow != nil && lease.Close != nil && lease.Publish != nil
}

func (w *Worker) reconcileCycle(ctx context.Context, backend WorkerBackend, cycle *workerCycle, lease *CycleLease, scheduled bool) (ReconcileResult, error) {
	policy, err := lease.Config.EffectiveAutomountSync()
	if err != nil || !policy.Enabled {
		return ReconcileResult{}, errors.Join(ErrPolicy, err)
	}
	cycle.interval = policy.RefreshInterval
	cycle.session, err = lease.Borrow(ctx)
	if err != nil {
		if cycle.session != nil {
			cycle.session.Close()
		}
		return ReconcileResult{}, err
	}
	session := cycle.session
	if session == nil {
		return ReconcileResult{}, ErrSession
	}
	defer session.Close()
	if readerErr := cycle.ensureReader(backend, lease); readerErr != nil {
		return ReconcileResult{}, readerErr
	}
	w.mu.Lock()
	w.status.Generation = cycle.revision
	w.mu.Unlock()
	snapshot, generation, err := w.compileCycle(ctx, cycle.reader, lease.Config)
	if err != nil {
		return ReconcileResult{}, err
	}
	var result ReconcileResult
	err = lease.Publish(ctx, func(ctx context.Context) error {
		if !session.Current() || lease.Context.Err() != nil {
			return ErrSession
		}
		var reconcileErr error
		result, reconcileErr = backend.Reconcile(ctx, generation, snapshot, scheduled)
		if reconcileErr != nil {
			return &operationError{"reconcile worker publication", reconcileErr}
		}
		return nil
	})
	return result, err
}

func (c *workerCycle) ensureReader(backend WorkerBackend, lease *CycleLease) error {
	if c.reader != nil && c.revision == lease.Revision {
		return nil
	}
	var err error
	c.reader, err = NewReader(lease.Config, func(context.Context) (Session, error) {
		return heldSession{c.session}, nil
	})
	if err != nil {
		return err
	}
	c.revision = lease.Revision
	backend.SetReader(c.reader)
	return nil
}

func (w *Worker) compileCycle(ctx context.Context, reader *Reader, cfg *config.Config) (*Snapshot, *Generation, error) {
	snapshot, err := reader.Read(ctx)
	if err != nil {
		return nil, nil, err
	}
	compiler, err := NewCompiler(cfg, nil, w.deps.ProtectedPaths...)
	if err != nil {
		return nil, nil, err
	}
	compilation, err := compiler.Compile(ctx, snapshot)
	if err != nil {
		return nil, nil, err
	}
	generation, err := compiler.Render(ctx, compilation)
	if err != nil {
		return nil, nil, err
	}
	w.mu.Lock()
	w.status.Maps, w.status.Entries = len(snapshot.Maps), 0
	for _, m := range snapshot.Maps {
		w.status.Entries += len(m.Entries)
	}
	w.status.Unreferenced, w.status.Units = len(compilation.Unreferenced), len(generation.Files)
	w.mu.Unlock()
	return snapshot, generation, nil
}

func (w *Worker) scheduleRetry(started time.Time, result ReconcileResult, err error, reader *Reader, interval time.Duration, backoff *time.Duration) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.status.LastDurationSeconds = time.Since(started).Seconds()
	wait := interval
	switch err {
	case nil:
		*backoff = initialWorkerBackoff
		w.status.LastSuccess = time.Now()
	default:
		w.status.Error = workerError(err)
		if result.State == "" {
			w.status.State = statusDegraded
		}
		pendingConfirmation := errors.Is(err, ErrPendingConfirmation)
		if reader != nil && !pendingConfirmation {
			reader.ResetRemovalEvidence()
		}
		if !pendingConfirmation && !errors.Is(err, ErrPendingActive) {
			w.status.Failures++
			wait = *backoff
			*backoff = min(*backoff*2, interval)
		}
	}
	wait = max(jitterRetry(wait), minWorkerRetryWait)
	w.status.NextRetry = time.Now().Add(wait)
	return wait
}

// Jitter is bounded to +/-10%, including failures.
func jitterRetry(wait time.Duration) time.Duration {
	var random [8]byte
	_, _ = rand.Read(random[:])
	fraction := float64(binary.LittleEndian.Uint64(random[:])>>11) / (1 << 53)
	return time.Duration(float64(wait) * (workerJitterBase + workerJitterSpan*fraction))
}

func hashText(h [32]byte) string {
	if h == [32]byte{} {
		return ""
	}
	return hex.EncodeToString(h[:])
}

func (w *Worker) record(r ReconcileResult) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r.State != "" {
		w.status.State = r.State
	}
	if r.DesiredHash != [32]byte{} {
		w.status.DesiredHash = hashText(r.DesiredHash)
		w.status.DesiredSourceHash, w.status.DesiredPolicyHash = hashText(r.DesiredSourceHash), hashText(r.DesiredPolicyHash)
	}
	if r.PublishedHash != [32]byte{} {
		w.status.AppliedHash = hashText(r.PublishedHash)
		w.status.AppliedSourceHash, w.status.AppliedPolicyHash = hashText(r.PublishedSourceHash), hashText(r.PublishedPolicyHash)
	}
	if r.State != "" {
		w.status.Pending, w.status.RecoveryRequired = len(r.PendingTargets), r.RecoveryRequired
		w.status.Changed = r.ChangedUnits
	}
	w.status.Publications += r.Publications
	w.status.Reloads += r.Reloads
	w.status.PublicationDurationSeconds += r.PublicationDuration.Seconds()
	w.status.ReloadDurationSeconds += r.ReloadDuration.Seconds()
	if r.Observed != nil {
		w.recordObserved(r.Observed)
	}
}

func (w *Worker) recordObserved(observed []UnitHealth) {
	w.status.Mounts, w.status.Automounts = HealthCounts{}, HealthCounts{}
	for _, u := range observed {
		count := &w.status.Mounts
		if strings.HasSuffix(u.Name, unitSuffixAutomount) {
			count = &w.status.Automounts
		}
		switch u.ActiveState {
		case unitStateActive:
			count.Active++
		case unitStateInact:
			count.Inactive++
		case unitStateFailed:
			count.Failed++
		default:
			count.Transitioning++
		}
		if u.JobID != 0 {
			count.Jobs++
		}
	}
}

func workerError(err error) string {
	switch {
	case errors.Is(err, ErrPendingActive):
		return "pending_active"
	case errors.Is(err, ErrPendingConfirmation):
		return "pending_confirmation"
	case errors.Is(err, ErrRecoveryRequired):
		return statusRecoveryRequired
	case errors.Is(err, context.Canceled), errors.Is(err, ErrSession):
		return "obsolete_or_unavailable_session"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrConflict), errors.Is(err, ErrOwnership):
		return "ownership_or_local_conflict"
	case errors.Is(err, ErrSchema), errors.Is(err, ErrPolicy), errors.Is(err, ErrRepresentation):
		return "invalid_directory_candidate"
	default:
		return "sync_failed"
	}
}
