package automount

import (
	"context"
	"errors"
	"time"
)

// LifecycleTimeout bounds a lifecycle operation. Failure recovery can use a
// separate budget so it can proceed after the original context is canceled.
const LifecycleTimeout = 120 * time.Second

// Lifecycle errors distinguish deferrals due to active mounts, jobs, or
// missing removal confirmation from a failed systemd job.
var (
	ErrPendingActive       = errors.New("automount generation deferred by active mounts or jobs")
	ErrPendingConfirmation = errors.New("automount removals require separate scheduled confirmation")
	ErrJobFailed           = errors.New("systemd automount job did not complete successfully")
)

// UnitObservation contains private effective configuration. Do not log it.
type UnitObservation struct {
	Name, LoadState, ActiveState, SubState, FragmentPath, Where string
	DropInPaths                                                 []string
	JobID                                                       uint32
	What, Type, Options                                         string
	TimeoutUSec, IdleUSec                                       uint64
	DirectoryMode                                               uint32
}

// LifecycleManager must await final job results, not just job submission.
// Mutations accept automount names only, and must never operate on mount jobs.
type LifecycleManager interface {
	ReadOnlySystemd
	Observe(context.Context, []string, bool) ([]UnitObservation, error)
	Reload(context.Context) error
	StartAutomount(context.Context, string) error
	StopAutomount(context.Context, string) error
	Close() error
}

// LifecycleDependencies configures manager access, removal evidence, and
// staged unit verification. A nil Reader leaves removals unconfirmed during
// reconciliation.
type LifecycleDependencies struct {
	Manager func(context.Context) (LifecycleManager, error)
	Reader  *Reader
	Verify  StagedVerifier
}

// UnitHealth reports a unit's observed state and job ID without exposing its
// effective mount configuration.
type UnitHealth struct {
	Name, LoadState, ActiveState, SubState string
	JobID                                  uint32
}

// ReconcileResult reports desired and durable publication fingerprints,
// deferred targets, observed health, and operation counts and timings. It can
// report partial progress alongside an error.
type ReconcileResult struct {
	State                                                              string
	DesiredHash, PublishedHash, DesiredSourceHash, PublishedSourceHash [32]byte
	DesiredPolicyHash, PublishedPolicyHash                             [32]byte
	PendingTargets                                                     []string
	Observed                                                           []UnitHealth
	RecoveryRequired                                                   bool
	ChangedUnits                                                       int
	Publications, Reloads                                              uint64
	PublicationDuration, ReloadDuration                                time.Duration
}

type pendingActiveError struct{ targets []string }

func (e *pendingActiveError) Error() string { return ErrPendingActive.Error() }
func (e *pendingActiveError) Unwrap() error { return ErrPendingActive }
