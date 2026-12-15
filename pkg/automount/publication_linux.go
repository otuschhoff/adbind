//go:build linux

package automount

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// OpenPublisher requires root, an explicit guard, and exclusive ownership of
// the host publication lock. The caller must close the publisher.
func OpenPublisher(ctx context.Context, deps PublisherDependencies) (*Publisher, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("automount publication requires root")
	}
	return openPublisherPaths(ctx, deps, publisherPaths{root: "/", state: StateDirectory, units: UnitDirectory, mountinfo: pathProcMountInfo, fstab: pathEtcFstab})
}

func openPublisherPaths(ctx context.Context, deps PublisherDependencies, paths publisherPaths) (_ *Publisher, err error) {
	if deps.Guard == nil {
		return nil, errors.New("publication requires an explicit lifecycle/removal guard")
	}
	if deps.Systemd == nil {
		deps.Systemd = SystemdReadFunc(ReadSystemd)
	}
	p := &Publisher{paths: paths, deps: deps, credentials: verifyCredentials, fault: paths.fault}
	if p.deps.Verify == nil {
		p.deps.Verify = func(ctx context.Context, directory string, names []string) error {
			return verifyStagedUnitsWithFault(ctx, directory, names, p.fault)
		}
	}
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
	if checkPublisherDirectoryErr := checkPublisherDirectory(int(p.root.Fd()), paths.uid, false); checkPublisherDirectoryErr != nil {
		return nil, checkPublisherDirectoryErr
	}
	var created bool
	p.state, created, err = p.directory(ctx, paths.state, !paths.existing, true)
	if err != nil {
		return nil, err
	}
	if err := p.acquireHostLock(ctx); err != nil {
		return nil, err
	}
	if err := p.openPublicationState(ctx, created); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Publisher) acquireHostLock(ctx context.Context) error {
	fd := -1
	err := p.boundary(ctx, "create:host.lock", func() error {
		var operationErr error
		flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if !p.paths.existing {
			flags |= unix.O_CREAT
		}
		fd, operationErr = unix.Openat(int(p.state.Fd()), "host.lock", flags, modeFileSecret)
		if operationErr != nil {
			return fmt.Errorf("open publication host lock: %w", operationErr)
		}
		return nil
	})
	if fd >= 0 {
		p.lock = os.NewFile(uintptr(fd), "automount host lock")
	}
	if err != nil {
		return err
	}
	var stat unix.Stat_t
	if fstatErr := unix.Fstat(fd, &stat); fstatErr != nil {
		return fmt.Errorf("inspect publication host lock metadata: %w", fstatErr)
	}
	if stat.Uid != p.paths.uid || stat.Mode != unix.S_IFREG|modeFileSecret || stat.Nlink != 1 {
		return ErrOwnership
	}
	if flockErr := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); flockErr != nil {
		if errors.Is(flockErr, unix.EWOULDBLOCK) {
			return ErrPublisherBusy
		}
		return fmt.Errorf("acquire publication host lock: %w", flockErr)
	}
	if syncErr := p.sync(ctx, p.lock, "host-lock"); syncErr != nil {
		return syncErr
	}
	return p.sync(ctx, p.state, "lock-directory")
}

func (p *Publisher) openPublicationState(ctx context.Context, created bool) error {
	paths := p.paths
	var err error
	p.units, _, err = p.directory(ctx, paths.units, false, false)
	if err != nil {
		return err
	}
	p.wants, _, err = p.directory(ctx, paths.units+"/"+WantsDirectory, !paths.existing, false)
	if err != nil {
		return err
	}
	if created {
		initial := Manifest{Version: 1}
		sum, digestErr := digest(initial)
		if digestErr != nil {
			return digestErr
		}
		if privateWriteErr := p.privateWrite(ctx, "manifest.json", manifestDocument{initial, sum}, MaxManifestBytes); privateWriteErr != nil {
			return privateWriteErr
		}
	}
	p.current, err = p.loadManifest(ctx)
	if err != nil {
		return err
	}
	p.pending, _, err = p.loadJournal(ctx)
	if err != nil {
		return err
	}
	if !paths.existing {
		return p.cleanStateTemps(ctx)
	}
	return nil
}

func (p *Publisher) cleanStateTemps(ctx context.Context) error {
	for _, name := range []string{".manifest.json.next", ".pending.json.next"} {
		entry, err := p.read(ctx, p.state, name, modeFileSecret, MaxJournalBytes)
		if err != nil {
			return err
		}
		if entry.exists {
			if err := p.unlink(ctx, p.state, name, false); err != nil {
				return err
			}
			if err := p.sync(ctx, p.state, "state-temp-cleanup"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *Publisher) lease(ctx context.Context) error {
	if p.closed || p.lock == nil {
		return ErrOwnership
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("verify publication lease: %w", err)
	}
	var held, visible unix.Stat_t
	if err := unix.Fstat(int(p.lock.Fd()), &held); err != nil {
		return fmt.Errorf("verify held publication lock identity: %w", err)
	}
	if err := unix.Fstatat(int(p.state.Fd()), "host.lock", &visible, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return errors.Join(ErrOwnership, err)
	}
	if held.Ino != visible.Ino || held.Dev != visible.Dev || held.Nlink != 1 || visible.Mode != unix.S_IFREG|modeFileSecret || visible.Uid != p.paths.uid {
		return ErrOwnership
	}
	for _, item := range []struct {
		name    string
		held    *os.File
		private bool
	}{
		{p.paths.state, p.state, true}, {p.paths.units, p.units, false}, {p.paths.units + "/" + WantsDirectory, p.wants, false},
	} {
		dir, _, err := p.directory(ctx, item.name, false, item.private)
		if err != nil {
			return errors.Join(ErrOwnership, err)
		}
		a, aErr := item.held.Stat()
		b, bErr := dir.Stat()
		err = errors.Join(aErr, bErr, dir.Close())
		if err != nil {
			return err
		}
		if !os.SameFile(a, b) {
			return ErrOwnership
		}
	}
	return nil
}

// Close releases the host lock and directory handles. It does not recover or
// discard a pending journal.
func (p *Publisher) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var err error
	for _, f := range []*os.File{p.lock, p.wants, p.units, p.state, p.root} {
		if f != nil {
			err = errors.Join(err, f.Close())
		}
	}
	return err
}

// State rechecks durable publication metadata under the host lease and
// returns the committed generation and whether recovery is pending.
func (p *Publisher) State(ctx context.Context) (PublicationState, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.lease(ctx); err != nil {
		return PublicationState{}, err
	}
	current, err := p.loadManifest(ctx)
	if err != nil {
		return PublicationState{}, err
	}
	pending, _, err := p.loadJournal(ctx)
	if err != nil {
		return PublicationState{}, err
	}
	if p.pending != nil && pending == nil {
		return PublicationState{}, ErrRecoveryRequired
	}
	a, err := digest(current)
	if err != nil {
		return PublicationState{}, err
	}
	b, err := digest(p.current)
	if err != nil {
		return PublicationState{}, err
	}
	if err := verifyManifestTransition(a, b, pending); err != nil {
		return PublicationState{}, err
	}
	if pending == nil {
		if err := p.verifyOwned(ctx, current); err != nil {
			return PublicationState{}, err
		}
	}
	p.current, p.pending = current, pending
	return PublicationState{p.current.Serial, p.current.Hash, p.current.PolicyHash, p.current.SourceHash, p.pending != nil}, nil
}

func (p *Publisher) ownership(m Manifest) Ownership {
	result := Ownership{Files: make(map[string][32]byte), Links: make(map[string]string)}
	for _, f := range m.Files {
		result.Files[p.physical(p.paths.units)+"/"+f.Name] = f.Hash
	}
	for _, l := range m.Links {
		result.Links[p.physical(p.paths.units)+"/"+WantsDirectory+"/"+path.Base(l.Path)] = l.Target
	}
	return result
}

func (p *Publisher) physical(logical string) string {
	if p.paths.root == "/" {
		return logical
	}
	return p.paths.root + logical
}

func (p *Publisher) verifyOwned(ctx context.Context, m Manifest) error {
	ids := identityMap(m)
	for _, f := range m.Files {
		disk, err := p.read(ctx, p.units, f.Name, modeFilePublic, MaxUnitBytes)
		if err != nil {
			return err
		}
		if !disk.exists || !bytes.Equal(disk.data, f.Data) || disk.stat.Ino != ids[f.Path].Inode || disk.stat.Dev != ids[f.Path].Device {
			return ErrOwnership
		}
	}
	for _, l := range m.Links {
		disk, err := p.read(ctx, p.wants, path.Base(l.Path), 0, 0)
		if err != nil {
			return err
		}
		if !disk.exists || disk.link != l.Target || disk.stat.Ino != ids[l.Path].Inode || disk.stat.Dev != ids[l.Path].Device {
			return ErrOwnership
		}
	}
	return nil
}

// Plan preflights a generation against the current manifest without exposing
// artifacts. It refuses to proceed while a journal is pending.
func (p *Publisher) Plan(ctx context.Context, g *Generation) (*PublicationPlan, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.lease(ctx); err != nil {
		return nil, err
	}
	if p.pending != nil {
		return nil, ErrRecoveryRequired
	}
	onDisk, ok, err := p.loadJournal(ctx)
	if err != nil {
		return nil, err
	}
	if ok {
		p.pending = onDisk
		return nil, ErrRecoveryRequired
	}
	if validateGenerationErr := validateGeneration(ctx, g); validateGenerationErr != nil {
		return nil, validateGenerationErr
	}
	current, err := p.loadManifest(ctx)
	if err != nil {
		return nil, err
	}
	a, _ := digest(current)
	b, _ := digest(p.current)
	if a != b {
		return nil, ErrOwnership
	}
	if current.Serial == ^uint64(0) {
		return nil, ErrLimit
	}
	next := generationManifest(g, current.Serial+1, current)
	if validatePendingManifestErr := validatePendingManifest(ctx, next, true); validatePendingManifestErr != nil {
		return nil, validatePendingManifestErr
	}
	if preflightErr := p.preflight(ctx, g, current, next); preflightErr != nil {
		return nil, preflightErr
	}
	plan := &PublicationPlan{publisher: p, old: copyManifest(current), next: next, Changes: changes(current, next)}
	plan.seal, err = digest(struct {
		Old, Next Manifest
		Changes   PublicationChanges
	}{plan.old, plan.next, plan.Changes})
	return plan, err
}

func (p *Publisher) saveJournal(ctx context.Context, j publicationJournal) error {
	sum, err := digest(j)
	if err != nil {
		return err
	}
	err = p.privateWrite(ctx, "pending.json", journalDocument{j, sum}, MaxJournalBytes)
	if err == nil {
		saved := j
		saved.Old.Identities = slices.Clone(j.Old.Identities)
		saved.New.Identities = slices.Clone(j.New.Identities)
		p.pending = &saved
	}
	return err
}

// Stage rechecks an unmodified plan from this publisher and prepares verified
// artifacts without exposing the final unit paths. It may return a transaction
// alongside an error if a journal already needs recovery.
func (p *Publisher) Stage(ctx context.Context, plan *PublicationPlan) (*PublicationTransaction, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if leaseErr := p.lease(ctx); leaseErr != nil {
		return nil, leaseErr
	}
	if plan == nil || plan.publisher != p || p.pending != nil {
		return nil, ErrRecoveryRequired
	}
	sum, err := digest(struct {
		Old, Next Manifest
		Changes   PublicationChanges
	}{plan.old, plan.next, plan.Changes})
	if err != nil || sum != plan.seal {
		return nil, ErrOwnership
	}
	current, err := p.loadManifest(ctx)
	if err != nil {
		return nil, err
	}
	oldSum, _ := digest(plan.old)
	currentSum, _ := digest(current)
	if oldSum != currentSum {
		return nil, ErrOwnership
	}
	if verifyOwnedErr := p.verifyOwned(ctx, current); verifyOwnedErr != nil {
		return nil, verifyOwnedErr
	}
	if plan.unchanged() {
		return &PublicationTransaction{publisher: p, journal: publicationJournal{Old: plan.old, New: plan.old}, noop: true}, nil
	}
	if guardErr := p.guard(ctx, changes(plan.old, plan.next)); guardErr != nil {
		return nil, guardErr
	}
	id, err := transactionID()
	if err != nil {
		return nil, err
	}
	j := publicationJournal{Version: 1, ID: id, Old: copyManifest(plan.old), New: copyManifest(plan.next)}
	if saveJournalErr := p.saveJournal(ctx, j); saveJournalErr != nil {
		return nil, errors.Join(ErrRecoveryRequired, saveJournalErr)
	}
	tx := &PublicationTransaction{publisher: p, journal: j}
	if !plan.Changes.Changed {
		tx.journal.Verified = true
		if verifiedJournalErr := p.saveJournal(ctx, tx.journal); verifiedJournalErr != nil {
			return tx, errors.Join(ErrRecoveryRequired, verifiedJournalErr)
		}
		return tx, nil
	}
	return tx, p.stageArtifacts(ctx, tx)
}

func (plan *PublicationPlan) unchanged() bool {
	return !plan.Changes.Changed && plan.old.PolicyHash == plan.next.PolicyHash && plan.old.SourceHash == plan.next.SourceHash &&
		slices.Equal(plan.old.Metadata, plan.next.Metadata) && slices.Equal(plan.old.Credentials, plan.next.Credentials)
}

func (p *Publisher) guard(ctx context.Context, c PublicationChanges) error {
	if err := p.deps.Guard.CheckPublication(ctx, PublicationChanges{
		Targets: slices.Clone(c.Targets), RemovedUnits: slices.Clone(c.RemovedUnits), Changed: c.Changed,
	}); err != nil {
		return &operationError{"check automount publication guard", err}
	}
	return nil
}

// Recover checks durable state under the host lease. It finalizes a verified
// committed journal or returns an uncommitted transaction for the caller to
// roll back. With no journal it verifies the manifest's owned artifacts.
func (p *Publisher) Recover(ctx context.Context) (*PublicationTransaction, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.lease(ctx); err != nil {
		return nil, err
	}
	current, err := p.loadManifest(ctx)
	if err != nil {
		return nil, err
	}
	j, _, err := p.loadJournal(ctx)
	if err != nil {
		return nil, err
	}
	if j == nil {
		if err := p.verifyUnjournaledManifest(current); err != nil {
			return nil, err
		}
	}
	p.current, p.pending = current, j
	if err := p.cleanStateTemps(ctx); err != nil {
		return nil, err
	}
	if j == nil {
		return nil, p.verifyOwned(ctx, current)
	}
	oldSum, _ := digest(j.Old)
	newSum, _ := digest(j.New)
	actual, _ := digest(current)
	if actual != oldSum && actual != newSum {
		return nil, ErrRecoveryRequired
	}
	tx := &PublicationTransaction{publisher: p, journal: *j}
	if actual == newSum {
		if err := p.verifyOwned(ctx, current); err != nil {
			return nil, err
		}
		if err := p.finish(ctx, tx); err != nil {
			return nil, err
		}
		return nil, nil //nolint:nilnil // Exported Recover returns (nil, nil) when no pending transaction remains.
	}
	return tx, nil
}

func (p *Publisher) verifyUnjournaledManifest(current Manifest) error {
	if p.pending != nil {
		return ErrRecoveryRequired
	}
	actual, err := digest(current)
	if err != nil {
		return err
	}
	expected, err := digest(p.current)
	if err != nil {
		return err
	}
	return verifyManifestTransition(actual, expected, nil)
}

func (p *Publisher) transaction(ctx context.Context, tx *PublicationTransaction) error {
	if tx == nil || tx.publisher != p || p.pending == nil || tx.journal.ID != p.pending.ID {
		return ErrRecoveryRequired
	}
	if err := p.lease(ctx); err != nil {
		return err
	}
	onDisk, _, err := p.loadJournal(ctx)
	if err != nil {
		return err
	}
	if onDisk == nil || onDisk.ID != tx.journal.ID {
		return ErrOwnership
	}
	expected := tx.journal
	expected.Exposed, expected.Verified = onDisk.Exposed, onDisk.Verified
	if !onDisk.Verified {
		expected.New.Identities = onDisk.New.Identities
		expected.Stage = onDisk.Stage
	}
	want, err := digest(expected)
	if err != nil {
		return err
	}
	actual, err := digest(*onDisk)
	if err != nil {
		return err
	}
	if want != actual {
		return ErrOwnership
	}
	tx.journal = *onDisk
	p.pending = onDisk
	current, err := p.loadManifest(ctx)
	if err != nil {
		return err
	}
	a, _ := digest(current)
	b, _ := digest(tx.journal.Old)
	if a != b {
		return ErrRecoveryRequired
	}
	return nil
}

// Changes returns the affected targets and removals derived from the
// transaction's old and new manifests.
func (tx *PublicationTransaction) Changes() PublicationChanges {
	tx.publisher.mu.Lock()
	defer tx.publisher.mu.Unlock()
	return changes(tx.journal.Old, tx.journal.New)
}

// Apply rechecks publication safety and exposes the verified candidate without
// committing the manifest. The caller must arrange lifecycle completion
// before committing.
func (tx *PublicationTransaction) Apply(ctx context.Context) error {
	p := tx.publisher
	p.mu.Lock()
	defer p.mu.Unlock()
	if tx.noop {
		if err := p.auditNoop(ctx, tx); err != nil {
			return err
		}
		tx.applied = true
		return nil
	}
	if err := p.transaction(ctx, tx); err != nil {
		return err
	}
	if tx.rolledBack || !tx.journal.Verified {
		return ErrRecoveryRequired
	}
	if tx.applied {
		return p.verifyOwned(ctx, tx.journal.New)
	}
	if err := p.guard(ctx, changes(tx.journal.Old, tx.journal.New)); err != nil {
		return err
	}
	if err := p.revalidateCandidate(ctx, tx.journal.New); err != nil {
		return err
	}
	if err := p.checkCandidateCollisions(ctx, tx.journal.Old, tx.journal.New); err != nil {
		return err
	}
	if !changes(tx.journal.Old, tx.journal.New).Changed {
		if err := p.verifyOwned(ctx, tx.journal.New); err != nil {
			return err
		}
		tx.applied = true
		return nil
	}
	if err := tx.markExposed(ctx); err != nil {
		return err
	}
	err := p.reconcile(ctx, tx, tx.journal.Old, tx.journal.New)
	if err != nil {
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 120*time.Second)
		defer cancel()
		rollbackErr := p.rollback(recoveryCtx, tx)
		return errors.Join(&operationError{"publish automount generation", err}, ErrRecoveryRequired, rollbackErr)
	}
	tx.applied = true
	return nil
}

func (tx *PublicationTransaction) markExposed(ctx context.Context) error {
	if tx.journal.Exposed {
		return nil
	}
	tx.journal.Exposed = true
	if err := tx.publisher.saveJournal(ctx, tx.journal); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	return nil
}

// Commit is the AM05 caller's acknowledgement that required reload/
// activation completed. File publication alone must never call it implicitly.
func (tx *PublicationTransaction) Commit(ctx context.Context) error {
	p := tx.publisher
	p.mu.Lock()
	defer p.mu.Unlock()
	if tx.noop {
		if !tx.applied {
			return ErrRecoveryRequired
		}
		return p.auditNoop(ctx, tx)
	}
	if err := p.transaction(ctx, tx); err != nil {
		return err
	}
	if !tx.applied || tx.rolledBack {
		return ErrRecoveryRequired
	}
	if err := p.verifyOwned(ctx, tx.journal.New); err != nil {
		return err
	}
	if err := validateManifest(ctx, tx.journal.New); err != nil {
		return err
	}
	sum, err := digest(tx.journal.New)
	if err != nil {
		return err
	}
	if err := p.privateWrite(ctx, "manifest.json", manifestDocument{tx.journal.New, sum}, MaxManifestBytes); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	p.current = copyManifest(tx.journal.New)
	return p.finish(ctx, tx)
}

// Rollback restores the prior artifacts if the candidate was exposed.
// It leaves the journal for FinishRollback after any required lifecycle work.
func (tx *PublicationTransaction) Rollback(ctx context.Context) error {
	p := tx.publisher
	p.mu.Lock()
	defer p.mu.Unlock()
	if tx.noop {
		if err := p.auditNoop(ctx, tx); err != nil {
			return err
		}
		tx.rolledBack = true
		return nil
	}
	if err := p.transaction(ctx, tx); err != nil {
		return err
	}
	return p.rollback(ctx, tx)
}

func (p *Publisher) rollback(ctx context.Context, tx *PublicationTransaction) error {
	if err := p.guard(ctx, changes(tx.journal.Old, tx.journal.New)); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	if !tx.journal.Exposed {
		if err := p.verifyOwned(ctx, tx.journal.Old); err != nil {
			return err
		}
	} else if err := p.reconcile(ctx, tx, tx.journal.New, tx.journal.Old); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	tx.applied, tx.rolledBack = false, true
	return nil
}

// FinishRollback acknowledges AM05's recovery reload/restored triggers when
// Exposed was true. The journal remains durable until that explicit boundary.
func (tx *PublicationTransaction) FinishRollback(ctx context.Context) error {
	p := tx.publisher
	p.mu.Lock()
	defer p.mu.Unlock()
	if tx.noop {
		if !tx.rolledBack {
			return ErrRecoveryRequired
		}
		return p.auditNoop(ctx, tx)
	}
	if err := p.transaction(ctx, tx); err != nil {
		return err
	}
	if !tx.rolledBack {
		return ErrRecoveryRequired
	}
	if err := p.verifyOwned(ctx, tx.journal.Old); err != nil {
		return err
	}
	return p.finish(ctx, tx)
}

func (p *Publisher) finish(ctx context.Context, tx *PublicationTransaction) error {
	if err := p.cleanStage(ctx, tx); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}

	if err := p.boundary(ctx, "delete:pending.json", func() error {
		if err := p.lease(ctx); err != nil {
			return err
		}
		journal, _, err := p.loadJournal(ctx)
		if err != nil {
			return err
		}
		if journal == nil {
			return ErrOwnership
		}
		actual, err := digest(*journal)
		if err != nil {
			return err
		}
		expected, err := digest(tx.journal)
		if err != nil {
			return err
		}
		if actual != expected {
			return ErrOwnership
		}
		return unix.Unlinkat(int(p.state.Fd()), "pending.json", 0)
	}); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	if err := p.sync(ctx, p.state, "completed-journal"); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	p.pending = nil
	return nil
}

func (p *Publisher) auditNoop(ctx context.Context, tx *PublicationTransaction) error {
	if p.pending != nil {
		return ErrRecoveryRequired
	}
	if err := p.lease(ctx); err != nil {
		return err
	}
	pending, _, err := p.loadJournal(ctx)
	if err != nil {
		return err
	}
	if pending != nil {
		return ErrRecoveryRequired
	}
	current, err := p.loadManifest(ctx)
	if err != nil {
		return err
	}
	sum, err := digest(current)
	if err != nil {
		return err
	}
	old, err := digest(tx.journal.Old)
	if err != nil {
		return err
	}
	if sum != old {
		return ErrOwnership
	}
	return p.verifyOwned(ctx, current)
}
