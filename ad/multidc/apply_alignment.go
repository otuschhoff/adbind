package multidc

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// AlignmentBaseline is a controller's observed direct user membership for one
// group alongside its count of preserved non-user links.
type AlignmentBaseline struct {
	Group      Identity
	Users      []Identity
	OtherCount int
}

// AlignmentGroupSpec describes one group's desired users and per-DC approved
// actions for [ApplyAlignment].
type AlignmentGroupSpec struct {
	Group    Identity
	Desired  []Identity
	Approved map[string][]Action // keyed by canonical DC host
}

// AlignmentVerification records one independent read-back verification result
// for a group on a domain controller.
type AlignmentVerification struct {
	Status     VerifyStatus
	Residual   []Action
	Issue      string
	ObservedAt time.Time
}

// AlignmentDCResult holds the dispatch and verification outcome for one
// (group, controller) pair.
type AlignmentDCResult struct {
	Host         string
	Write        WriteResult
	Sent         []Action
	Verification AlignmentVerification
}

// AlignmentTarget executes controller-specific apply and read-back verification
// for [ApplyAlignment].
type AlignmentTarget interface {
	Apply(
		ctx context.Context,
		replica Replica,
		spec AlignmentGroupSpec,
		approve func(AlignmentBaseline) ([]Action, error),
	) (WriteResult, error)
	Verify(ctx context.Context, replica Replica, spec AlignmentGroupSpec) (AlignmentBaseline, error)
}

// AlignmentOptions configures [ApplyAlignment].
type AlignmentOptions struct {
	Workers       int
	PerDC         time.Duration
	Verify        time.Duration
	MaxLinks      int
	Gates         *KeyedLocks
	IsUnreachable func(error) bool
}

// ApplyAlignment dispatches approved alignment deltas across writable replicas
// (one worker per DC at a time, serialized via Gates) and then verifies all
// replicas (writable and RODC) with exponential backoff.
func ApplyAlignment(
	ctx context.Context,
	roster []Replica,
	groups []AlignmentGroupSpec,
	target AlignmentTarget,
	opts AlignmentOptions,
) ([][]AlignmentDCResult, error) {
	if opts.PerDC <= 0 {
		opts.PerDC = defaultPerDC
	}
	if opts.Verify <= 0 {
		opts.Verify = defaultVerifyTimeout
	}
	if opts.Workers <= 0 {
		opts.Workers = 1
	}
	if opts.Gates == nil {
		opts.Gates = NewKeyedLocks()
	}

	deduped := deduplicateAlignmentRoster(roster)
	writable, rodc := partitionAlignmentRoster(deduped)
	results := initAlignmentResults(len(groups), writable, rodc)

	FanOut(ctx, len(writable), opts.Workers, func(dcIdx int) {
		for groupIdx := range groups {
			if ctx.Err() != nil {
				break
			}
			dispatchAlignmentDC(ctx, writable[dcIdx], groups[groupIdx], &results[groupIdx][dcIdx], target, opts)
		}
	})

	verifyAlignmentAll(ctx, deduped, groups, results, target, opts)
	if !AlignmentVerified(results) {
		return results, ErrUnverified
	}
	return results, nil
}

func deduplicateAlignmentRoster(roster []Replica) []Replica {
	seen := make(map[string]struct{}, len(roster))
	out := make([]Replica, 0, len(roster))
	for _, r := range roster {
		key := CanonicalHost(r.Host)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, r)
	}
	return out
}

func partitionAlignmentRoster(roster []Replica) ([]Replica, []Replica) {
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

func initAlignmentResults(groupCount int, writable, rodc []Replica) [][]AlignmentDCResult {
	results := make([][]AlignmentDCResult, groupCount)
	for i := range groupCount {
		row := make([]AlignmentDCResult, 0, len(writable)+len(rodc))
		for _, dc := range writable {
			row = append(row, AlignmentDCResult{
				Host:         dc.Host,
				Write:        WriteResult{Outcome: WriteNotSent, Issue: "dispatch not started"},
				Verification: AlignmentVerification{Status: VerifyUnverified},
			})
		}
		for _, dc := range rodc {
			row = append(row, AlignmentDCResult{
				Host:         dc.Host,
				Write:        WriteResult{Outcome: WriteNotApplicable},
				Verification: AlignmentVerification{Status: VerifyUnverified},
			})
		}
		results[i] = row
	}
	return results
}

// AlignmentVerified reports whether every (group, controller) result has a
// known-good write outcome and VerifyVerified read-back status.
func AlignmentVerified(results [][]AlignmentDCResult) bool {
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

func dispatchAlignmentDC(
	ctx context.Context,
	dc Replica,
	spec AlignmentGroupSpec,
	row *AlignmentDCResult,
	target AlignmentTarget,
	opts AlignmentOptions,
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
	write, err := target.Apply(attempt, dc, spec, func(observed AlignmentBaseline) ([]Action, error) {
		if opts.MaxLinks > 0 && len(spec.Desired) > opts.MaxLinks-observed.OtherCount {
			return nil, ErrLinkLimit
		}
		fresh, _, _ := Diff(spec.Desired, observed.Users)
		checked, driftErr := CheckDrift(approved, fresh)
		if driftErr != nil {
			return nil, driftErr
		}
		retained = checked
		refreshed = true
		return fresh, nil
	})
	row.Write = validateAlignmentWrite(write, err, refreshed, len(retained))
	switch row.Write.Outcome {
	case WriteApplied, WriteUnknown, WriteRejected:
		row.Sent = retained
	case WriteNotSent, WriteNoop, WriteNotApplicable:
	}
}

func validateAlignmentWrite(write WriteResult, err error, refreshed bool, retainedLen int) WriteResult {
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

func verifyAlignmentAll(
	ctx context.Context,
	roster []Replica,
	groups []AlignmentGroupSpec,
	results [][]AlignmentDCResult,
	target AlignmentTarget,
	opts AlignmentOptions,
) {
	vctx, stop := context.WithTimeout(ctx, opts.Verify)
	defer stop()
	byHost := make(map[string]Replica, len(roster))
	for _, dc := range roster {
		byHost[dc.Host] = dc
	}
	for i := range results {
		slices.SortFunc(results[i], func(a, b AlignmentDCResult) int {
			return strings.Compare(a.Host, b.Host)
		})
	}
	delay := initialVerifyDelay
	for vctx.Err() == nil {
		if !verifyAlignmentRound(vctx, byHost, groups, results, target, opts) || !WaitBackoff(vctx, delay) {
			return
		}
		delay = min(2*delay, maxVerifyDelay)
	}
}

func verifyAlignmentRound(
	ctx context.Context,
	byHost map[string]Replica,
	groups []AlignmentGroupSpec,
	results [][]AlignmentDCResult,
	target AlignmentTarget,
	opts AlignmentOptions,
) bool {
	n := len(byHost)
	var pending atomic.Bool
	FanOut(ctx, len(groups)*n, opts.Workers, func(index int) {
		groupIdx, dcIdx := index/n, index%n
		row := &results[groupIdx][dcIdx]
		if row.Verification.Status == VerifyVerified {
			return
		}
		fresh := observeAlignmentDC(ctx, byHost[row.Host], groups[groupIdx], target, opts)
		if row.Verification.Status != VerifyMismatch || fresh.Status == VerifyVerified || fresh.Status == VerifyMismatch {
			row.Verification = fresh
		}
		if fresh.Status != VerifyVerified {
			pending.Store(true)
		}
	})
	return pending.Load()
}

func observeAlignmentDC(
	ctx context.Context,
	dc Replica,
	spec AlignmentGroupSpec,
	target AlignmentTarget,
	opts AlignmentOptions,
) AlignmentVerification {
	attempt, stop := context.WithTimeout(ctx, opts.PerDC)
	defer stop()
	baseline, err := target.Verify(attempt, dc, spec)
	switch {
	case err != nil && opts.IsUnreachable != nil && opts.IsUnreachable(err):
		return AlignmentVerification{Status: VerifyUnreachable, Issue: "protected controller pin unavailable"}
	case err != nil || attempt.Err() != nil:
		return AlignmentVerification{Status: VerifyUnverified, Issue: "complete membership read-back unavailable"}
	}
	residual, _, _ := Diff(spec.Desired, baseline.Users)
	if len(residual) == 0 {
		return AlignmentVerification{Status: VerifyVerified, ObservedAt: time.Now().UTC()}
	}
	return AlignmentVerification{Status: VerifyMismatch, Residual: residual, ObservedAt: time.Now().UTC()}
}
