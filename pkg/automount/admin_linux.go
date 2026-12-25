//go:build linux

package automount

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// LivePlanResult compares a desired generation with the installed manifest,
// including busy targets and whether removals require confirmation.
type LivePlanResult struct {
	DesiredHash                 string   `json:"desired_hash"`
	AppliedHash                 string   `json:"applied_hash"`
	SourceHash                  string   `json:"source_hash"`
	PolicyHash                  string   `json:"policy_hash"`
	Additions                   []string `json:"additions"`
	Changes                     []string `json:"changes"`
	Removals                    []string `json:"removals"`
	PendingTargets              []string `json:"pending_targets"`
	RemovalConfirmationRequired bool     `json:"removal_confirmation_required"`
}

func hostPublisherPaths() publisherPaths {
	return publisherPaths{root: "/", state: StateDirectory, units: UnitDirectory, mountinfo: pathProcMountInfo, fstab: pathEtcFstab}
}

const automountManifestVersion = 1

// openInspectionPublisher deliberately does not acquire/create a lock, create
// directories, recover a journal, sync files or clean temporary artifacts.
func openInspectionPublisher(ctx context.Context, paths publisherPaths) (_ *Publisher, err error) {
	if ctx == nil {
		return nil, errors.New("automount inspection requires context")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("start automount inspection: %w", ctxErr)
	}
	p := &Publisher{paths: paths, credentials: verifyCredentials}
	defer func() {
		if err != nil {
			err = errors.Join(err, p.Close())
		}
	}()
	if paths.root == "/" {
		p.root, err = os.Open("/")
	} else {
		p.root, err = inspectionDirectory(paths.root)
	}
	if err != nil {
		return nil, err
	}
	p.units, _, err = p.directory(ctx, paths.units, false, false)
	if err != nil {
		return nil, err
	}
	p.wants, _, err = p.directory(ctx, paths.units+"/"+WantsDirectory, false, false)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return nil, err
	}
	p.state, _, err = p.directory(ctx, paths.state, false, true)
	if errors.Is(err, unix.ENOENT) {
		p.current = Manifest{Version: automountManifestVersion}
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	p.current, err = p.loadManifest(ctx)
	if err != nil {
		return nil, err
	}
	p.pending, _, err = p.loadJournal(ctx)
	if err != nil {
		return nil, err
	}
	if len(p.current.Links) != 0 && p.wants == nil {
		return nil, ErrOwnership
	}
	return p, nil
}

// LivePlan checks a generation against the root user's live host state without
// acquiring the publication lock, modifying artifacts, or recovering a journal.
func LivePlan(ctx context.Context, g *Generation) (LivePlanResult, error) {
	if os.Geteuid() != 0 {
		return LivePlanResult{}, errors.New("live automount planning requires root")
	}
	return livePlanPaths(ctx, g, func(ctx context.Context) (LifecycleManager, error) {
		manager, err := openPlanManager(ctx)
		if err != nil {
			return nil, err
		}
		return manager, nil
	}, hostPublisherPaths())
}

func (p *Publisher) inspectDirectories(ctx context.Context) error {
	for _, item := range []struct {
		path    string
		file    *os.File
		private bool
	}{{p.paths.state, p.state, true}, {p.paths.units, p.units, false}, {p.paths.units + "/" + WantsDirectory, p.wants, false}} {
		visible, _, err := p.directory(ctx, item.path, false, item.private)
		if item.file == nil && errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		var heldStat, visibleStat unix.Stat_t
		if item.file == nil {
			return errors.Join(ErrOwnership, visible.Close())
		}
		err = unix.Fstat(int(item.file.Fd()), &heldStat)
		err = errors.Join(err, unix.Fstat(int(visible.Fd()), &visibleStat), visible.Close())
		if err != nil {
			return err
		}
		if heldStat.Dev != visibleStat.Dev || heldStat.Ino != visibleStat.Ino {
			return ErrOwnership
		}
	}
	return nil
}

func livePlanPaths(ctx context.Context, g *Generation, open func(context.Context) (LifecycleManager, error), paths publisherPaths) (_ LivePlanResult, err error) {
	result := LivePlanResult{Additions: []string{}, Changes: []string{}, Removals: []string{}, PendingTargets: []string{}}
	if ctx == nil {
		return result, errors.New("live automount planning requires context")
	}
	if open == nil {
		return result, errors.New("live planning manager opener is missing")
	}
	if g == nil {
		return result, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, LifecycleTimeout)
	defer cancel()
	if validateGenerationErr := validateGeneration(ctx, g); validateGenerationErr != nil {
		return result, validateGenerationErr
	}
	p, err := openInspectionPublisher(ctx, paths)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	if p.pending != nil {
		return result, ErrRecoveryRequired
	}
	manager, err := open(ctx)
	if err != nil {
		return result, err
	}
	if manager == nil {
		return result, errors.New("live planning manager is missing")
	}
	defer func() { err = errors.Join(err, manager.Close()) }()
	next := generationManifest(g, p.current.Serial+1, p.current)
	diff := changes(p.current, next)
	p.deps.Systemd = manager
	p.deps.Guard = PublicationGuardFunc(func(ctx context.Context, c PublicationChanges) error {
		r := &Reconciler{manager: manager, confirmed: true}
		err := r.checkPublication(ctx, c)
		if pending, ok := errors.AsType[*pendingActiveError](err); ok {
			result.PendingTargets = slices.Clone(pending.targets)
			return nil
		}
		return err
	})
	if err := p.preflight(ctx, g, p.current, next); err != nil {
		return result, err
	}
	result.recordUnitDiff(p.current, g)
	result.Removals = append(result.Removals, diff.RemovedUnits...)
	result.RemovalConfirmationRequired = len(result.Removals) != 0
	result.DesiredHash, result.AppliedHash = hashText(g.Hash), hashText(p.current.Hash)
	result.SourceHash, result.PolicyHash = hashText(g.SourceHash), hashText(g.PolicyHash)
	if err := p.verifyOwned(ctx, p.current); err != nil {
		return result, err
	}
	if err := p.inspectDirectories(ctx); err != nil {
		return result, err
	}
	if err := p.verifyInspectionState(ctx); err != nil {
		return result, err
	}
	slices.Sort(result.Additions)
	slices.Sort(result.Changes)
	return result, nil
}

func (r *LivePlanResult) recordUnitDiff(current Manifest, g *Generation) {
	oldFiles := make(map[string][32]byte, len(current.Files))
	for _, f := range current.Files {
		oldFiles[f.Name] = f.Hash
	}
	for _, f := range g.Files {
		if hash, exists := oldFiles[f.Name]; !exists {
			r.Additions = append(r.Additions, f.Name)
		} else if hash != f.Hash {
			r.Changes = append(r.Changes, f.Name)
		}
	}
}

func (p *Publisher) verifyInspectionState(ctx context.Context) error {
	if p.state == nil {
		return nil
	}
	current, err := p.loadManifest(ctx)
	if err != nil {
		return err
	}
	before, err := digest(p.current)
	if err != nil {
		return fmt.Errorf("hash initial automount manifest: %w", err)
	}
	after, err := digest(current)
	if err != nil {
		return fmt.Errorf("hash refreshed automount manifest: %w", err)
	}
	journal, _, err := p.loadJournal(ctx)
	if err != nil {
		return err
	}
	if before != after || journal != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// Cleanup grants administrative removal authority only after acquiring the
// same daemon-owned host lock. It never reads AD or credential contents.
func Cleanup(ctx context.Context) (ReconcileResult, error) {
	if err := CheckRuntimeAuthority(ctx); err != nil {
		return ReconcileResult{}, err
	}
	return cleanupPaths(ctx, LifecycleDependencies{}, hostPublisherPaths())
}

func cleanupPaths(ctx context.Context, deps LifecycleDependencies, paths publisherPaths) (_ ReconcileResult, err error) {
	var result ReconcileResult
	inspection, err := openInspectionPublisher(ctx, paths)
	if err != nil {
		return result, err
	}
	exists := inspection.state != nil
	var expected unix.Stat_t
	if exists {
		if fstatErr := unix.Fstat(int(inspection.state.Fd()), &expected); fstatErr != nil {
			return result, errors.Join(fstatErr, inspection.Close())
		}
	}
	if closeErr := inspection.Close(); closeErr != nil {
		return result, closeErr
	}
	if !exists {
		return ReconcileResult{State: statusClean}, nil
	}
	paths.existing = true
	r, err := openReconcilerPaths(ctx, deps, paths)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	var actual unix.Stat_t
	if err := unix.Fstat(int(r.publisher.state.Fd()), &actual); err != nil {
		return result, fmt.Errorf("verify automount state directory identity: %w", err)
	}
	if expected.Dev != actual.Dev || expected.Ino != actual.Ino {
		return result, ErrOwnership
	}
	return r.cleanup(ctx)
}

func (r *Reconciler) cleanup(ctx context.Context) (ReconcileResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reloads, r.reloadDuration = 0, 0
	ctx, cancel := context.WithTimeout(ctx, LifecycleTimeout)
	defer cancel()
	result, err := r.cleanupWithManager(ctx)
	result.Reloads, result.ReloadDuration = r.reloads, r.reloadDuration
	m := r.publication()
	result.PublishedHash, result.PublishedSourceHash, result.PublishedPolicyHash = m.Hash, m.SourceHash, m.PolicyHash
	if err != nil {
		result = resultError(result, err)
	}
	return result, err
}

func (r *Reconciler) cleanupWithManager(ctx context.Context) (_ ReconcileResult, err error) {
	defer func() { err = r.end(err) }()
	return r.cleanupLocked(ctx)
}

func (r *Reconciler) cleanupLocked(ctx context.Context) (ReconcileResult, error) {
	var result ReconcileResult
	if err := r.begin(ctx); err != nil {
		return result, err
	}
	state, err := r.publisher.State(ctx)
	if err != nil {
		return result, err
	}
	if state.Pending {
		if recoverErr := r.recoverForCleanup(ctx); recoverErr != nil {
			return result, recoverErr
		}
	}

	old := r.publication()
	if len(old.Files) == 0 {
		result.State = statusClean
		return result, nil
	}
	g := &Generation{SourceHash: old.SourceHash, PolicyHash: old.PolicyHash}
	g.Hash = generationHash(g, false)
	g.seal = generationHash(g, true)
	r.confirmed = true
	plan, err := r.publisher.Plan(ctx, g)
	if err != nil {
		return result, err
	}
	tx, err := r.publisher.Stage(ctx, plan)
	if err != nil {
		if tx != nil {
			err = r.fail(ctx, err)
		}
		return result, err
	}
	started := time.Now()
	err = r.applyCleanup(ctx, old, tx)
	result.PublicationDuration = time.Since(started)
	if err != nil {
		return result, err
	}
	result.State, result.Publications, result.ChangedUnits = statusClean, 1, len(old.Files)
	return result, nil
}

func (r *Reconciler) applyCleanup(ctx context.Context, old Manifest, tx *PublicationTransaction) error {
	if err := r.quiesce(ctx, old, tx.journal.New, tx.Changes(), false); err != nil {
		return r.fail(ctx, err)
	}
	r.quiescent = true
	if err := tx.Apply(ctx); err != nil {
		return r.fail(ctx, err)
	}
	if err := r.reload(ctx); err != nil {
		return r.fail(ctx, err)
	}
	if err := r.verifyRetired(ctx, tx.Changes().RemovedUnits); err != nil {
		return r.fail(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return r.fail(ctx, err)
	}
	return nil
}

func (r *Reconciler) recoverForCleanup(ctx context.Context) error {
	r.publisher.mu.Lock()
	journal := *r.publisher.pending
	r.publisher.mu.Unlock()
	names := manifestNames(journal.Old)
	names = append(names, manifestNames(journal.New)...)
	slices.Sort(names)
	observed, err := r.observe(ctx, slices.Compact(names), false)
	if err != nil {
		return err
	}
	retired := changes(journal.Old, journal.New).RemovedUnits
	committed := r.publication().Serial == journal.New.Serial
	for _, u := range observed {
		if u.JobID != 0 || strings.HasSuffix(u.Name, unitSuffixMount) && mountBusy(u) ||
			strings.HasSuffix(u.Name, unitSuffixAutomount) && u.ActiveState != unitStateActive && u.ActiveState != unitStateInact && u.ActiveState != unitStateFailed {
			return ErrPendingActive
		}
		_, isRetired := slices.BinarySearch(retired, u.Name)
		if committed && isRetired && (u.LoadState != unitLoadNotFound || mountBusy(u)) {
			return ErrConflict
		}
	}
	if recoverErr := r.recover(ctx); recoverErr != nil {
		return recoverErr
	}
	r.recovering, r.quiescent = false, false
	_, err = r.publisher.State(ctx)
	return err
}
