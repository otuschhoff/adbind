package multidc

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// DesiredStateBaseline is a controller's observed direct user membership for
// one group alongside its count of preserved non-user links.
type DesiredStateBaseline struct {
	Group      Identity
	Users      []Identity
	OtherCount int
}

// DesiredStateGroupSpec describes one group's desired users and per-DC
// approved actions for [ApplyDesiredState].
type DesiredStateGroupSpec struct {
	Group    Identity
	Desired  []Identity
	Approved map[string][]Action // keyed by canonical DC host
}

// DesiredStateVerification records one independent read-back verification
// result for a group on a domain controller.
type DesiredStateVerification struct {
	Status     VerifyStatus
	Residual   []Action
	Issue      string
	ObservedAt time.Time
}

// DesiredStateDCResult holds the dispatch and verification outcome for one
// (group, controller) pair.
type DesiredStateDCResult struct {
	Host         string
	Write        WriteResult
	Sent         []Action
	Verification DesiredStateVerification
}

// DesiredStateTarget executes controller-specific apply and read-back
// verification for [ApplyDesiredState].
type DesiredStateTarget interface {
	Apply(
		ctx context.Context,
		replica Replica,
		spec DesiredStateGroupSpec,
		approve func(DesiredStateBaseline) ([]Action, error),
	) (WriteResult, error)
	Verify(ctx context.Context, replica Replica, spec DesiredStateGroupSpec) (DesiredStateBaseline, error)
}

// DesiredStateOptions configures [ApplyDesiredState].
type DesiredStateOptions struct {
	Workers           int
	PerDC             time.Duration
	Verify            time.Duration
	MaxLinks          int
	MaxResidualBytes  int64
	Gates             *KeyedLocks
	IsUnreachable     func(error) bool
	ValidateBaseline  func(DesiredStateGroupSpec, DesiredStateBaseline) ([]Identity, error)
	IdentityCostBytes func(Identity) int64
}

// ApplyDesiredState dispatches approved desired-state deltas across writable
// replicas (one worker per DC at a time, serialized via Gates) and then
// verifies all replicas (writable and RODC) with exponential backoff.
func ApplyDesiredState(
	ctx context.Context,
	roster []Replica,
	groups []DesiredStateGroupSpec,
	target DesiredStateTarget,
	opts DesiredStateOptions,
) ([][]DesiredStateDCResult, error) {
	opts = normalizeDesiredStateOptions(opts)
	writable, rodc := partitionDesiredStateRoster(roster)
	results := initDesiredStateResults(len(groups), writable, rodc)

	FanOut(ctx, len(writable), opts.Workers, func(dcIdx int) {
		for groupIdx := range groups {
			if ctx.Err() != nil {
				break
			}
			dispatchDesiredStateDC(ctx, writable[dcIdx], groups[groupIdx], &results[groupIdx][dcIdx], target, opts)
		}
	})

	verifyDesiredStateAll(ctx, roster, groups, results, target, opts)
	if !DesiredStateVerified(results) {
		return results, ErrUnverified
	}
	return results, nil
}

func normalizeDesiredStateOptions(opts DesiredStateOptions) DesiredStateOptions {
	if opts.PerDC <= 0 {
		opts.PerDC = defaultPerDC
	}
	if opts.Verify <= 0 {
		opts.Verify = defaultVerifyTimeout
	}
	if opts.Workers <= 0 {
		opts.Workers = 1
	}
	return opts
}

func partitionDesiredStateRoster(roster []Replica) ([]Replica, []Replica) {
	writable := make([]Replica, 0, len(roster))
	rodc := make([]Replica, 0, len(roster))
	for _, r := range roster {
		if r.Role == RoleRODC {
			rodc = append(rodc, r)
		} else {
			writable = append(writable, r)
		}
	}
	return writable, rodc
}

func initDesiredStateResults(groupCount int, writable, rodc []Replica) [][]DesiredStateDCResult {
	results := make([][]DesiredStateDCResult, groupCount)
	for i := range groupCount {
		row := make([]DesiredStateDCResult, 0, len(writable)+len(rodc))
		for _, dc := range writable {
			row = append(row, DesiredStateDCResult{
				Host:         dc.Host,
				Write:        WriteResult{Outcome: WriteNotSent, Issue: "dispatch not started"},
				Verification: DesiredStateVerification{Status: VerifyUnverified},
			})
		}
		for _, dc := range rodc {
			row = append(row, DesiredStateDCResult{
				Host:         dc.Host,
				Write:        WriteResult{Outcome: WriteNotApplicable},
				Verification: DesiredStateVerification{Status: VerifyUnverified},
			})
		}
		results[i] = row
	}
	return results
}

// DesiredStateVerified reports whether every (group, controller) result has a
// known-good write outcome and VerifyVerified read-back status.
func DesiredStateVerified(results [][]DesiredStateDCResult) bool {
	for _, group := range results {
		for _, dc := range group {
			if dc.Verification.Status != VerifyVerified {
				return false
			}
			switch dc.Write.Outcome {
			case WriteApplied, WriteNoop, WriteNotApplicable:
			case WriteNotSent, WriteRejected, WriteUnknown:
				return false
			default:
				return false
			}
		}
	}
	return true
}

func dispatchDesiredStateDC(
	ctx context.Context,
	dc Replica,
	spec DesiredStateGroupSpec,
	row *DesiredStateDCResult,
	target DesiredStateTarget,
	opts DesiredStateOptions,
) {
	attempt, cancel := context.WithTimeout(ctx, opts.PerDC)
	defer cancel()
	unlock, err := opts.Gates.Acquire(attempt, CanonicalHost(dc.Host))
	if err != nil {
		row.Write.Issue = "controller dispatch wait canceled or timed out"
		return
	}
	defer unlock()
	if attempt.Err() != nil {
		return
	}
	approved := spec.Approved[CanonicalHost(dc.Host)]
	var retained []Action
	var refreshed bool
	write, err := target.Apply(attempt, dc, spec, func(observed DesiredStateBaseline) ([]Action, error) {
		users, valErr := validateBaselineUsers(spec, observed, opts)
		if valErr != nil {
			return nil, valErr
		}
		if opts.MaxLinks > 0 && len(spec.Desired) > opts.MaxLinks-observed.OtherCount {
			return nil, ErrLinkLimit
		}
		fresh, _, _ := Diff(spec.Desired, users)
		checked, driftErr := CheckDrift(approved, fresh)
		if driftErr != nil {
			return nil, driftErr
		}
		retained = checked
		refreshed = true
		return fresh, nil
	})
	row.Write = validateDesiredStateWrite(write, err, refreshed, len(retained))
	switch row.Write.Outcome {
	case WriteApplied, WriteUnknown, WriteRejected:
		row.Sent = retained
	case WriteNotSent, WriteNoop, WriteNotApplicable:
	}
}

func validateBaselineUsers(
	spec DesiredStateGroupSpec,
	observed DesiredStateBaseline,
	opts DesiredStateOptions,
) ([]Identity, error) {
	if opts.ValidateBaseline != nil {
		return opts.ValidateBaseline(spec, observed)
	}
	return observed.Users, nil
}

func validateDesiredStateWrite(write WriteResult, err error, refreshed bool, retainedLen int) WriteResult {
	switch write.Outcome {
	case WriteNotSent, WriteUnknown, WriteRejected:
	case WriteNoop:
		if !refreshed || retainedLen != 0 {
			return WriteResult{Outcome: WriteUnknown, Issue: "backend did not establish a fresh no-op"}
		}
	case WriteApplied:
		if retainedLen == 0 {
			return WriteResult{Outcome: WriteUnknown, Issue: "backend acknowledgement lacks an approved fresh delta"}
		}
	case WriteNotApplicable:
		fallthrough
	default:
		write = WriteResult{Outcome: WriteUnknown, Issue: "backend did not establish a write outcome"}
	}
	if err != nil && write.Issue == "" {
		write.Issue = err.Error()
	}
	return write
}

func verifyDesiredStateAll(
	ctx context.Context,
	roster []Replica,
	groups []DesiredStateGroupSpec,
	results [][]DesiredStateDCResult,
	target DesiredStateTarget,
	opts DesiredStateOptions,
) {
	vctx, stop := context.WithTimeout(ctx, opts.Verify)
	defer stop()
	byHost := make(map[string]Replica, len(roster))
	for _, dc := range roster {
		byHost[dc.Host] = dc
	}
	for i := range results {
		slices.SortFunc(results[i], func(a, b DesiredStateDCResult) int {
			return strings.Compare(a.Host, b.Host)
		})
	}
	var retained atomic.Int64
	delay := initialVerifyDelay
	for vctx.Err() == nil {
		if !verifyDesiredStateRound(vctx, byHost, groups, results, target, opts, &retained) || !WaitBackoff(vctx, delay) {
			return
		}
		delay = min(2*delay, maxVerifyDelay)
	}
}

func verifyDesiredStateRound(
	ctx context.Context,
	byHost map[string]Replica,
	groups []DesiredStateGroupSpec,
	results [][]DesiredStateDCResult,
	target DesiredStateTarget,
	opts DesiredStateOptions,
	retained *atomic.Int64,
) bool {
	n := len(byHost)
	var pending atomic.Bool
	FanOut(ctx, len(groups)*n, opts.Workers, func(index int) {
		groupIdx, dcIdx := index/n, index%n
		row := &results[groupIdx][dcIdx]
		if row.Verification.Status == VerifyVerified {
			return
		}
		fresh := observeDesiredStateDC(ctx, byHost[row.Host], groups[groupIdx], target, opts)
		if row.Verification.Status != VerifyMismatch || fresh.Status == VerifyVerified || fresh.Status == VerifyMismatch {
			storeDesiredStateObservation(row, fresh, opts, retained)
		}
		if fresh.Status != VerifyVerified {
			pending.Store(true)
		}
	})
	return pending.Load()
}

func storeDesiredStateObservation(
	row *DesiredStateDCResult,
	fresh DesiredStateVerification,
	opts DesiredStateOptions,
	retained *atomic.Int64,
) {
	if opts.MaxResidualBytes > 0 && opts.IdentityCostBytes != nil {
		delta := residualActionBytes(fresh.Residual, opts.IdentityCostBytes) - residualActionBytes(row.Verification.Residual, opts.IdentityCostBytes)
		if retained.Add(delta) > opts.MaxResidualBytes {
			retained.Add(-delta)
			if row.Verification.Status != VerifyMismatch {
				row.Verification = DesiredStateVerification{Status: VerifyUnverified, Issue: "residual actions exceed the report budget"}
			}
			return
		}
	}
	row.Verification = fresh
}

func residualActionBytes(actions []Action, costFn func(Identity) int64) int64 {
	var total int64
	for _, action := range actions {
		total += costFn(action.User)
	}
	return total
}

func observeDesiredStateDC(
	ctx context.Context,
	dc Replica,
	spec DesiredStateGroupSpec,
	target DesiredStateTarget,
	opts DesiredStateOptions,
) DesiredStateVerification {
	attempt, stop := context.WithTimeout(ctx, opts.PerDC)
	defer stop()
	baseline, err := target.Verify(attempt, dc, spec)
	switch {
	case err != nil && opts.IsUnreachable != nil && opts.IsUnreachable(err):
		return DesiredStateVerification{Status: VerifyUnreachable, Issue: "protected controller pin unavailable"}
	case err != nil || attempt.Err() != nil:
		return DesiredStateVerification{Status: VerifyUnverified, Issue: "complete membership read-back unavailable"}
	}
	users, valErr := validateBaselineUsers(spec, baseline, opts)
	if valErr != nil {
		return DesiredStateVerification{Status: VerifyUnverified, Issue: "invalid membership read-back evidence"}
	}
	residual, _, _ := Diff(spec.Desired, users)
	if len(residual) == 0 {
		return DesiredStateVerification{Status: VerifyVerified, ObservedAt: time.Now().UTC()}
	}
	return DesiredStateVerification{Status: VerifyMismatch, Residual: residual, ObservedAt: time.Now().UTC()}
}
