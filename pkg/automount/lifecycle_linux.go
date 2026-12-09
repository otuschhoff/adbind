//go:build linux

package automount

import (
	"context"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

type pendingActiveError struct{ targets []string }

func (e *pendingActiveError) Error() string { return ErrPendingActive.Error() }
func (e *pendingActiveError) Unwrap() error { return ErrPendingActive }

// Reconciler owns the publisher and serializes unit deployment and recovery.
// It manages automount triggers but does not start or stop mount units.
type Reconciler struct {
	mu                                       sync.Mutex
	deps                                     LifecycleDependencies
	publisher                                *Publisher
	manager                                  LifecycleManager
	confirmed, quiescent, recovering, closed bool
	recoveredFailure                         bool
	reloads                                  uint64
	reloadDuration                           time.Duration
}

// OpenReconciler requires root and acquires the exclusive host publication
// lock. It opens a lifecycle manager later, for each operation.
func OpenReconciler(ctx context.Context, deps LifecycleDependencies) (*Reconciler, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("automount reconciliation requires root")
	}
	return openReconcilerPaths(ctx, deps, publisherPaths{root: "/", state: StateDirectory, units: UnitDirectory, mountinfo: pathProcMountInfo, fstab: pathEtcFstab})
}

func openReconcilerPaths(ctx context.Context, deps LifecycleDependencies, paths publisherPaths) (*Reconciler, error) {
	r := &Reconciler{deps: deps}
	p, err := openPublisherPaths(ctx, PublisherDependencies{
		Guard: PublicationGuardFunc(r.checkPublication), Verify: deps.Verify,
		Systemd: SystemdReadFunc(func(ctx context.Context) (*SystemdView, error) {
			if r.manager == nil {
				return nil, ErrRecoveryRequired
			}
			return r.manager.Inspect(ctx)
		}),
	}, paths)
	if err != nil {
		return nil, err
	}
	r.publisher = p
	return r, nil
}

// Close releases the publisher and its host lock after any in-flight operation.
func (r *Reconciler) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	return r.publisher.Close()
}

// SetReader replaces the source of removal evidence for subsequent
// reconciliations. Passing nil denies removal during reconciliation.
func (r *Reconciler) SetReader(reader *Reader) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deps.Reader = reader
}

func (r *Reconciler) reload(ctx context.Context) error {
	started := time.Now()
	err := r.manager.Reload(ctx)
	r.reloads++
	r.reloadDuration += time.Since(started)
	if err != nil {
		return &operationError{"reload systemd manager", err}
	}
	return nil
}

func (r *Reconciler) begin(ctx context.Context) error {
	r.reloads, r.reloadDuration = 0, 0
	if r.closed {
		return ErrOwnership
	}
	var manager LifecycleManager
	var err error
	if r.deps.Manager != nil {
		manager, err = r.deps.Manager(ctx)
	} else {
		var native *SystemdLifecycleManager
		native, err = OpenLifecycleManager(ctx)
		if native != nil {
			manager = native
		}
	}
	if err != nil {
		return &operationError{"open reconciliation manager", err}
	}
	if manager == nil {
		return errors.New("lifecycle manager returned no connection")
	}
	r.manager = manager
	r.confirmed = false
	r.quiescent = false
	r.recovering = false
	r.recoveredFailure = false
	r.reloads, r.reloadDuration = 0, 0
	return nil
}

func (r *Reconciler) end(err error) error {
	pendingConfirmation := errors.Is(err, ErrPendingConfirmation)
	var closeErr error
	if r.manager != nil {
		closeErr = r.manager.Close()
		err = errors.Join(err, closeErr)
		r.manager = nil
	}
	if err != nil && (!pendingConfirmation || closeErr != nil) && r.deps.Reader != nil {
		r.deps.Reader.ResetRemovalEvidence()
	}
	return err
}

func manifestNames(m Manifest) []string {
	names := make([]string, 0, len(m.Files))
	for _, f := range m.Files {
		names = append(names, f.Name)
	}
	return names
}

func observeMap(units []UnitObservation, names []string) (map[string]UnitObservation, error) {
	if len(units) != len(names) {
		return nil, ErrConflict
	}
	allowed := make(map[string]bool, len(names))
	for _, n := range names {
		allowed[n] = true
	}
	result := make(map[string]UnitObservation, len(units))
	for _, u := range units {
		if !allowed[u.Name] {
			return nil, ErrConflict
		}
		if _, duplicate := result[u.Name]; duplicate {
			return nil, ErrConflict
		}
		switch u.ActiveState {
		case unitStateActive, unitStateInact, unitStateFailed, "activating", "deactivating", "reloading", "maintenance":
		default:
			return nil, ErrConflict
		}
		switch u.LoadState {
		case unitLoadLoaded, unitLoadNotFound, "masked", "error", "bad-setting", "merged", "stub":
		default:
			return nil, ErrConflict
		}
		if u.LoadState == unitLoadLoaded && (u.Where == "" || !canonicalAbsolute(u.Where)) {
			return nil, ErrConflict
		}
		result[u.Name] = u
	}
	return result, nil
}

func mountBusy(u UnitObservation) bool {
	return u.JobID != 0 || u.ActiveState != unitStateInact && u.ActiveState != unitStateFailed
}

func (r *Reconciler) observe(ctx context.Context, names []string, load bool) (map[string]UnitObservation, error) {
	units, err := r.manager.Observe(ctx, slices.Clone(names), load)
	if err != nil {
		return nil, &operationError{"observe systemd units", err}
	}
	return observeMap(units, names)
}

func (r *Reconciler) checkPublication(ctx context.Context, c PublicationChanges) error {
	if r.manager == nil {
		return ErrRecoveryRequired
	}
	if len(c.Targets) > 2*MaxMountPairs || len(c.RemovedUnits) > 2*MaxMountPairs {
		return ErrLimit
	}
	if len(c.RemovedUnits) != 0 && !r.confirmed && !r.recovering {
		return ErrPendingConfirmation
	}
	var names []string
	for _, target := range c.Targets {
		mount, auto, err := unitNames(target)
		if err != nil {
			return err
		}
		names = append(names, mount, auto)
	}
	view, err := r.observe(ctx, names, false)
	if err != nil {
		return err
	}
	var pending []string
	for _, target := range c.Targets {
		mount, auto, _ := unitNames(target)
		m, a := view[mount], view[auto]
		if mountBusy(m) || !automountReady(a, r.quiescent) {
			pending = append(pending, target)
		}
	}
	if len(pending) != 0 {
		return &pendingActiveError{pending}
	}
	return nil
}

func automountReady(a UnitObservation, quiescent bool) bool {
	if a.JobID != 0 {
		return false
	}
	switch a.ActiveState {
	case unitStateInact, unitStateFailed:
		return true
	case unitStateActive:
		return !quiescent
	default:
		return false
	}
}

func (r *Reconciler) publication() Manifest {
	r.publisher.mu.Lock()
	defer r.publisher.mu.Unlock()
	return copyManifest(r.publisher.current)
}

func resultError(result ReconcileResult, err error) ReconcileResult {
	var pending *pendingActiveError
	switch {
	case errors.As(err, &pending):
		result.State = "pending_active"
		result.PendingTargets = slices.Clone(pending.targets)
	case errors.Is(err, ErrPendingConfirmation):
		result.State = "pending_confirmation"
	case errors.Is(err, ErrRecoveryRequired):
		result.State = statusRecoveryRequired
	default:
		result.State = "conflict"
	}
	return result
}

// Reconcile recovers pending publication before deploying a generation and
// commits only after systemd verification and trigger activation. When a
// reader is configured, the snapshot must match the generation; scheduled
// indicates whether the cycle can count toward removal confirmation.
func (r *Reconciler) Reconcile(ctx context.Context, g *Generation, snapshot *Snapshot, scheduled bool) (ReconcileResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reloads, r.reloadDuration = 0, 0
	ctx, cancel := context.WithTimeout(ctx, LifecycleTimeout)
	defer cancel()
	var result ReconcileResult
	err := r.reconcileLocked(ctx, g, snapshot, scheduled, &result)
	r.recordLifecycleResult(&result, err)
	if err != nil {
		result = resultError(result, err)
		if r.recoveredFailure && result.State == statusRecoveryRequired {
			result.State = statusDegraded
		}
		err = &operationError{"reconcile automount lifecycle", err}
	}
	return result, err
}

func (r *Reconciler) recordLifecycleResult(result *ReconcileResult, err error) {
	result.Reloads, result.ReloadDuration = r.reloads, r.reloadDuration
	m := r.publication()
	result.PublishedHash, result.PublishedSourceHash, result.PublishedPolicyHash = m.Hash, m.SourceHash, m.PolicyHash
	r.publisher.mu.Lock()
	result.RecoveryRequired = r.publisher.pending != nil || !r.recoveredFailure && errors.Is(err, ErrRecoveryRequired)
	r.publisher.mu.Unlock()
}

func (r *Reconciler) reconcileLocked(ctx context.Context, g *Generation, snapshot *Snapshot, scheduled bool, result *ReconcileResult) (err error) {
	defer func() { err = r.end(err) }()
	if err = validateGeneration(ctx, g); err != nil {
		return err
	}
	result.DesiredHash = g.Hash
	result.DesiredSourceHash = g.SourceHash
	result.DesiredPolicyHash = g.PolicyHash
	if r.deps.Reader != nil && (snapshot == nil || snapshot.Hash != g.SnapshotHash || snapshot.SourceHash != g.SourceHash) {
		return errors.New("reconciliation requires the matching complete reader snapshot")
	}
	if err = r.begin(ctx); err != nil {
		return err
	}
	if err = r.recover(ctx); err != nil {
		return err
	}
	r.recovering = false
	r.quiescent = false
	old := r.publication()
	next := generationManifest(g, old.Serial+1, old)
	diff := changes(old, next)
	result.ChangedUnits = changedUnitCount(old, next)
	if err = r.confirmRemoval(snapshot, diff, scheduled); err != nil {
		return err
	}
	plan, err := r.publisher.Plan(ctx, g)
	if err != nil {
		return err
	}
	tx, err := r.publisher.Stage(ctx, plan)
	if err != nil {
		if tx != nil {
			err = r.fail(ctx, err)
		}
		return err
	}
	publishing := time.Now()
	defer func() { result.PublicationDuration = time.Since(publishing) }()
	return r.applyReconciliation(ctx, tx, diff, result)
}

func (r *Reconciler) confirmRemoval(snapshot *Snapshot, diff PublicationChanges, scheduled bool) error {
	if r.deps.Reader == nil {
		r.confirmed = len(diff.RemovedUnits) == 0
	} else {
		var err error
		r.confirmed, err = r.deps.Reader.ConfirmRemovals(snapshot, diff.RemovedUnits, scheduled)
		if err != nil {
			return err
		}
	}
	if !r.confirmed {
		return ErrPendingConfirmation
	}
	return nil
}

func (r *Reconciler) applyReconciliation(ctx context.Context, tx *PublicationTransaction, diff PublicationChanges, result *ReconcileResult) error {
	if diff.Changed {
		if err := r.quiesce(ctx, tx.journal.Old, tx.journal.New, diff, false); err != nil {
			return r.fail(ctx, err)
		}
		r.quiescent = true
	}
	if err := tx.Apply(ctx); err != nil {
		return r.fail(ctx, err)
	}
	r.quiescent = false
	if diff.Changed {
		if err := r.reloadAndVerifyRetired(ctx, diff.RemovedUnits); err != nil {
			return r.fail(ctx, err)
		}
	}
	observed, err := r.activate(ctx, tx.journal.New, diff.Changed)
	result.Observed = observed
	if err != nil {
		return r.fail(ctx, err)
	}
	if err = tx.Commit(ctx); err != nil {
		// Commit may have durably advanced the manifest before a cleanup error.
		// Recovery, rather than blind rollback, resolves that uncertainty.
		return r.fail(ctx, err)
	}
	if !tx.noop {
		result.Publications = 1
	}
	result.State = "applied"
	for _, u := range result.Observed {
		if u.ActiveState == unitStateFailed || strings.HasSuffix(u.Name, unitSuffixAutomount) && u.ActiveState != unitStateActive {
			result.State = statusDegraded
		}
	}
	return nil
}

func (r *Reconciler) reloadAndVerifyRetired(ctx context.Context, names []string) error {
	if err := r.reload(ctx); err != nil {
		return err
	}
	return r.verifyRetired(ctx, names)
}

// Recover resolves an unfinished publication and verifies or restores
// triggers for the durable manifest without reading the directory.
func (r *Reconciler) Recover(ctx context.Context) (ReconcileResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reloads, r.reloadDuration = 0, 0
	ctx, cancel := context.WithTimeout(ctx, LifecycleTimeout)
	defer cancel()
	var result ReconcileResult
	err := r.recoverLocked(ctx, &result)
	r.recordLifecycleResult(&result, err)
	if err != nil {
		result = resultError(result, err)
		err = &operationError{"recover automount lifecycle", err}
	}
	return result, err
}

func (r *Reconciler) recoverLocked(ctx context.Context, result *ReconcileResult) (err error) {
	defer func() { err = r.end(err) }()
	if err = r.begin(ctx); err != nil {
		return err
	}
	if err = r.recover(ctx); err != nil {
		return err
	}
	result.Observed, err = r.activate(ctx, r.publication(), false)
	if err == nil {
		result.State = "recovered"
	}
	return err
}

func (r *Reconciler) recover(ctx context.Context) error {
	tx, err := r.publisher.Recover(ctx)
	if err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	if tx == nil {
		return nil
	}
	r.recovering = true
	r.quiescent = false
	diff := changes(tx.journal.Old, tx.journal.New)
	if err = r.quiesce(ctx, tx.journal.Old, tx.journal.New, diff, true); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	r.quiescent = true
	if err = tx.Rollback(ctx); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	r.quiescent = false
	if tx.journal.Exposed {
		if err = r.reload(ctx); err != nil {
			return errors.Join(ErrRecoveryRequired, err)
		}
		if err = r.verifyRetired(ctx, changes(tx.journal.New, tx.journal.Old).RemovedUnits); err != nil {
			return errors.Join(ErrRecoveryRequired, err)
		}
	}
	if _, err = r.activate(ctx, tx.journal.Old, tx.journal.Exposed); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	if err = tx.FinishRollback(ctx); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	r.recovering = false
	return nil
}

func (r *Reconciler) fail(ctx context.Context, primary error) error {
	recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), LifecycleTimeout)
	defer cancel()
	closeErr := r.manager.Close()
	r.manager = nil
	// A job may have been accepted despite a lost reply. Reconnect and observe
	// actual jobs/mounts before deciding that rollback is safe.
	if err := r.begin(recoveryCtx); err != nil {
		return errors.Join(primary, closeErr, ErrRecoveryRequired, err)
	}
	err := r.recover(recoveryCtx)
	if err != nil {
		return errors.Join(primary, closeErr, ErrRecoveryRequired, err)
	}
	r.recoveredFailure = true
	return errors.Join(primary, closeErr)
}

func checkOrigin(u UnitObservation, f UnitFile, physical string) error {
	target, _, valid := unitTarget(f.Name)
	if !valid || u.LoadState != unitLoadLoaded || u.FragmentPath != physical+"/"+f.Name || len(u.DropInPaths) != 0 || u.Where != target {
		return ErrConflict
	}
	return nil
}

func expectedProperties(f UnitFile) (map[string]string, error) {
	result := make(map[string]string)
	for line := range strings.SplitSeq(string(f.Data), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			result[k] = strings.ReplaceAll(v, "%%", "%")
		}
	}
	if result["Where"] == "" {
		return nil, ErrRecoveryRequired
	}
	return result, nil
}

func effectiveMatches(u UnitObservation, f UnitFile, physical string) error {
	if err := checkOrigin(u, f, physical); err != nil {
		return err
	}
	p, err := expectedProperties(f)
	if err != nil {
		return err
	}
	if u.DirectoryMode != modeDirPublic {
		return ErrConflict
	}
	timeout := p["TimeoutIdleSec"]
	isMount := strings.HasSuffix(f.Name, unitSuffixMount)
	if isMount {
		// Mounted What/Type/Options come from mountinfo and may include kernel
		// normalization/defaults. Verify configuration while inactive, not
		// by comparing runtime mount parameters with the fragment text.
		if !mountBusy(u) && (u.What != p["What"] || u.Type != p["Type"] || u.Options != p["Options"]) {
			return ErrConflict
		}
		timeout = p["TimeoutSec"]
	}
	d, err := time.ParseDuration(timeout)
	if err != nil || d < 0 {
		return ErrRecoveryRequired
	}
	wanted := uint64(d / time.Microsecond)
	actual := u.IdleUSec
	if isMount {
		actual = u.TimeoutUSec
	}
	if isMount && wanted == 0 {
		wanted = ^uint64(0)
	}
	if actual != wanted {
		return ErrConflict
	}
	return nil
}

func (r *Reconciler) quiesce(ctx context.Context, old, next Manifest, diff PublicationChanges, recovery bool) error {
	if err := r.checkPublication(ctx, diff); err != nil {
		return err
	}
	files := make(map[string]UnitFile)
	for _, f := range old.Files {
		files[f.Name] = f
	}
	if recovery {
		for _, f := range next.Files {
			files[f.Name] = f
		}
	}
	physical := r.publisher.physical(r.publisher.paths.units)
	oldArtifacts, newArtifacts := expectedArtifacts(old, false), expectedArtifacts(next, false)
	for _, target := range diff.Targets {
		mount, auto, _ := unitNames(target)
		f, exists := files[auto]
		if !exists {
			continue
		}
		view, err := r.observe(ctx, []string{mount, auto}, false)
		if err != nil {
			return err
		}
		a := view[auto]
		if mountBusy(view[mount]) || a.JobID != 0 {
			return &pendingActiveError{[]string{target}}
		}
		if err := r.quiesceObserved(
			ctx, diff, target, a, f, physical, oldArtifacts[auto], newArtifacts[auto], recovery,
		); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) quiesceObserved(
	ctx context.Context,
	diff PublicationChanges,
	target string,
	a UnitObservation,
	f UnitFile,
	physical string,
	old, next expectedArtifact,
	recovery bool,
) error {
	if a.LoadState == unitLoadNotFound && a.ActiveState == unitStateInact {
		return nil
	}
	if err := checkOrigin(a, f, physical); err != nil {
		return err
	}
	actual, err := r.publisher.read(ctx, r.publisher.units, f.Name, modeFilePublic, MaxUnitBytes)
	if err != nil {
		return err
	}
	if !matchesArtifact(actual, old) && (!recovery || !matchesArtifact(actual, next)) {
		return ErrOwnership
	}
	return r.quiesceTrigger(ctx, diff, target, a)
}

func (r *Reconciler) quiesceTrigger(ctx context.Context, diff PublicationChanges, target string, a UnitObservation) error {
	switch a.ActiveState {
	case unitStateInact, unitStateFailed:
		return nil
	case unitStateActive:
		mount, auto, _ := unitNames(target)
		if err := r.checkPublication(ctx, diff); err != nil {
			return err
		}
		if err := r.manager.StopAutomount(ctx, auto); err != nil {
			return &operationError{"stop superseded automount unit", err}
		}
		after, err := r.observe(ctx, []string{mount, auto}, false)
		if err != nil {
			return err
		}
		if !mountBusy(after[mount]) && after[auto].JobID == 0 && after[auto].ActiveState == unitStateInact {
			return nil
		}
	}
	return &pendingActiveError{[]string{target}}
}

func (r *Reconciler) activate(ctx context.Context, m Manifest, load bool) ([]UnitHealth, error) {
	names := manifestNames(m)
	view, err := r.observe(ctx, names, load)
	if err != nil {
		return nil, err
	}
	if !load {
		err = r.loadMissingUnits(ctx, names, view)
	}
	if err != nil {
		return nil, err
	}
	physical := r.publisher.physical(r.publisher.paths.units)
	files := make(map[string]UnitFile, len(m.Files))
	for _, f := range m.Files {
		files[f.Name] = f
		if effectiveMatchesErr := effectiveMatches(view[f.Name], f, physical); effectiveMatchesErr != nil {
			return nil, effectiveMatchesErr
		}
	}
	for _, meta := range m.Metadata {
		if pairErr := r.activatePair(ctx, m, meta, files, physical); pairErr != nil {
			return nil, pairErr
		}
	}
	// Verify all origins/properties again, including unrelated unchanged pairs,
	// after jobs; access may legitimately have activated a mount meanwhile.
	view, err = r.observe(ctx, names, false)
	if err != nil {
		return nil, err
	}
	return collectUnitHealth(m, view, physical, load)
}

func collectUnitHealth(m Manifest, view map[string]UnitObservation, physical string, load bool) ([]UnitHealth, error) {
	var health []UnitHealth
	for _, f := range m.Files {
		u := view[f.Name]
		if err := effectiveMatches(u, f, physical); err != nil {
			return nil, err
		}
		if load && strings.HasSuffix(f.Name, unitSuffixAutomount) && (u.ActiveState != unitStateActive || u.JobID != 0) {
			return nil, ErrJobFailed
		}
		health = append(health, UnitHealth{u.Name, u.LoadState, u.ActiveState, u.SubState, u.JobID})
	}
	return health, nil
}

func (r *Reconciler) activatePair(ctx context.Context, m Manifest, meta UnitMetadata, files map[string]UnitFile, physical string) error {
	names := []string{meta.MountUnit, meta.AutomountUnit}
	pair, err := r.observe(ctx, names, false)
	if err != nil {
		return err
	}
	mount, auto := pair[meta.MountUnit], pair[meta.AutomountUnit]
	if matchErr := effectiveMatches(mount, files[meta.MountUnit], physical); matchErr != nil {
		return matchErr
	}
	if matchErr := effectiveMatches(auto, files[meta.AutomountUnit], physical); matchErr != nil {
		return matchErr
	}
	if auto.ActiveState == unitStateActive && auto.JobID == 0 {
		return nil
	}
	if auto.JobID != 0 || auto.ActiveState == "activating" || auto.ActiveState == "deactivating" {
		return &pendingActiveError{[]string{meta.Where}}
	}
	// Mount failures are observed health, not a reason to repeatedly repair
	// triggers. Never start a trigger over an active/queued mount partner.
	if mountBusy(mount) || mount.ActiveState == unitStateFailed {
		return nil
	}
	if leaseErr := r.publisher.lease(ctx); leaseErr != nil {
		return leaseErr
	}
	if verifyErr := r.publisher.verifyOwned(ctx, m); verifyErr != nil {
		return verifyErr
	}
	if startErr := r.manager.StartAutomount(ctx, meta.AutomountUnit); startErr != nil {
		return &operationError{"start published automount unit", startErr}
	}
	pair, err = r.observe(ctx, []string{meta.MountUnit, meta.AutomountUnit}, false)
	if err != nil {
		return err
	}
	auto = pair[meta.AutomountUnit]
	if auto.ActiveState != unitStateActive || auto.JobID != 0 {
		return ErrJobFailed
	}
	return nil
}

func (r *Reconciler) loadMissingUnits(ctx context.Context, names []string, view map[string]UnitObservation) error {
	var missing []string
	for _, name := range names {
		if view[name].LoadState == unitLoadNotFound {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	loaded, err := r.observe(ctx, missing, true)
	if err != nil {
		return err
	}
	maps.Copy(view, loaded)
	return nil
}

func (r *Reconciler) verifyRetired(ctx context.Context, names []string) error {
	view, err := r.observe(ctx, names, false)
	if err != nil {
		return err
	}
	for _, u := range view {
		if u.LoadState != unitLoadNotFound || u.FragmentPath != "" || len(u.DropInPaths) != 0 || mountBusy(u) {
			return ErrConflict
		}
	}
	return nil
}
