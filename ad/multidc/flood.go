package multidc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	defaultCleanupTimeout = 5 * time.Second
	defaultPerDC          = 10 * time.Second
	defaultVerifyTimeout  = 30 * time.Second
	initialVerifyDelay    = 100 * time.Millisecond
	maxVerifyDelay        = time.Second
)

// PreparedWrite represents a preflighted, pinned controller modification ready
// for dispatch.
type PreparedWrite interface {
	Dispatch(ctx context.Context) (WriteResult, error)
	Close(ctx context.Context) error
}

// FloodTarget provides controller-level prepare and read-back verification for
// [Flood].
type FloodTarget interface {
	// Prepare opens and validates a protected write pin on a writable replica.
	// Returning (nil, ErrNoop) marks the replica as WriteNoop without opening a
	// write pin.
	Prepare(ctx context.Context, replica Replica) (PreparedWrite, error)

	// Observe performs an independent read-back check on any replica (writable
	// or RODC).
	Observe(ctx context.Context, replica Replica) (Observation, error)
}

// FloodReplicaResult records the write and read-back verification outcome for
// one replica in a [Flood] run.
type FloodReplicaResult struct {
	Replica      Replica
	Write        WriteResult
	Verification Observation
}

// FloodOptions configures [Flood].
type FloodOptions struct {
	Workers        int
	PerDC          time.Duration
	Verify         time.Duration
	Cleanup        time.Duration
	Gates          *KeyedLocks
	ValidatePrep   func(ctx context.Context, errs []error) error
	BeforeDispatch func(ctx context.Context, results []FloodReplicaResult) error
}

// Flood executes a safe multi-DC prepare -> gated dispatch -> exponential
// backoff verification workflow across replicas. All prepared pins are closed
// before Flood returns.
func Flood(
	ctx context.Context,
	replicas []Replica,
	target FloodTarget,
	opts FloodOptions,
) ([]FloodReplicaResult, error) {
	if ctx == nil || target == nil {
		return nil, errors.New("multidc: flood requires context and target")
	}
	opts = normalizeFloodOptions(opts)
	results := initFloodResults(replicas)
	pins, prepErrs := prepareFloodPins(ctx, results, target, opts)

	err := executeFlood(ctx, results, pins, prepErrs, target, opts)
	return results, errors.Join(err, closePrepared(ctx, pins, opts.Workers, opts.Cleanup))
}

func normalizeFloodOptions(opts FloodOptions) FloodOptions {
	if opts.PerDC <= 0 {
		opts.PerDC = defaultPerDC
	}
	if opts.Verify <= 0 {
		opts.Verify = defaultVerifyTimeout
	}
	if opts.Cleanup <= 0 {
		opts.Cleanup = defaultCleanupTimeout
	}
	if opts.Workers <= 0 {
		opts.Workers = 1
	}
	return opts
}

func initFloodResults(replicas []Replica) []FloodReplicaResult {
	results := make([]FloodReplicaResult, len(replicas))
	for i, r := range replicas {
		outcome := WriteNotSent
		if r.Role == RoleRODC {
			outcome = WriteNotApplicable
		}
		results[i] = FloodReplicaResult{
			Replica:      r,
			Write:        WriteResult{Outcome: outcome},
			Verification: Observation{Status: VerifyUnverified},
		}
	}
	return results
}

func prepareFloodPins(
	ctx context.Context,
	results []FloodReplicaResult,
	target FloodTarget,
	opts FloodOptions,
) ([]PreparedWrite, []error) {
	pins := make([]PreparedWrite, len(results))
	prepErrs := make([]error, len(results))
	FanOut(ctx, len(results), opts.Workers, func(i int) {
		if results[i].Replica.Role != RoleWritable {
			return
		}
		attempt, stop := context.WithTimeout(ctx, opts.PerDC)
		defer stop()
		pin, err := target.Prepare(attempt, results[i].Replica)
		switch {
		case errors.Is(err, ErrNoop) && pin == nil && attempt.Err() == nil:
			results[i].Write.Outcome = WriteNoop
			return
		case err == nil:
			err = attempt.Err()
		}
		if pin == nil && err == nil {
			err = errors.New("multidc: backend did not prepare a write")
		}
		pins[i] = pin
		prepErrs[i] = err
		if err != nil {
			results[i].Write.Issue = "writable target did not complete pre-dispatch checks"
		}
	})
	return pins, prepErrs
}

func executeFlood(
	ctx context.Context,
	results []FloodReplicaResult,
	pins []PreparedWrite,
	prepErrs []error,
	target FloodTarget,
	opts FloodOptions,
) error {
	if opts.ValidatePrep != nil {
		if err := opts.ValidatePrep(ctx, prepErrs); err != nil {
			return err
		}
	} else if err := ctx.Err(); err != nil {
		return fmt.Errorf("validate flood preparation: %w", err)
	}

	if opts.BeforeDispatch != nil {
		if err := opts.BeforeDispatch(ctx, results); err != nil {
			return err
		}
	}

	if ctx.Err() == nil {
		dispatchFloodPins(ctx, results, pins, prepErrs, opts)
	}

	verifyFlood(ctx, target, results, opts)
	if !FloodVerified(results) {
		return ErrUnverified
	}
	return nil
}

func dispatchFloodPins(
	ctx context.Context,
	results []FloodReplicaResult,
	pins []PreparedWrite,
	prepErrs []error,
	opts FloodOptions,
) {
	FanOut(ctx, len(pins), opts.Workers, func(i int) {
		if prepErrs[i] != nil || pins[i] == nil {
			return
		}
		attempt, stop := context.WithTimeout(ctx, opts.PerDC)
		defer stop()
		unlock, err := opts.Gates.Acquire(attempt, CanonicalHost(results[i].Replica.Host))
		if err != nil {
			results[i].Write.Issue = "dispatch deadline expired before the target was available"
			return
		}
		defer unlock()
		if attempt.Err() != nil {
			return
		}
		write, err := pins[i].Dispatch(attempt)
		results[i].Write = normalizeDispatchResult(write, err)
	})
}

func normalizeDispatchResult(write WriteResult, err error) WriteResult {
	switch write.Outcome {
	case WriteApplied, WriteRejected, WriteUnknown, WriteNotSent:
	case WriteNoop, WriteNotApplicable:
		write = WriteResult{Outcome: WriteUnknown}
	default:
		write = WriteResult{Outcome: WriteUnknown}
	}
	if err != nil && write.Issue == "" {
		write.Issue = "dispatch reported an error; see the independent write outcome"
	}
	return write
}

// FloodVerified reports whether every replica has a known-good write outcome
// and VerifyVerified read-back status.
func FloodVerified(rows []FloodReplicaResult) bool {
	for _, row := range rows {
		known := row.Write.Outcome == WriteApplied || row.Write.Outcome == WriteNoop ||
			(row.Replica.Role == RoleRODC && row.Write.Outcome == WriteNotApplicable)
		if !known || row.Verification.Status != VerifyVerified {
			return false
		}
	}
	return true
}

func closePrepared(ctx context.Context, pins []PreparedWrite, workers int, timeout time.Duration) error {
	cleanCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer stop()
	errs := make([]error, len(pins))
	FanOut(context.WithoutCancel(cleanCtx), len(pins), workers, func(i int) {
		if pins[i] != nil {
			errs[i] = pins[i].Close(cleanCtx)
		}
	})
	return errors.Join(errs...)
}

func verifyFlood(ctx context.Context, target FloodTarget, rows []FloodReplicaResult, opts FloodOptions) {
	vctx, stop := context.WithTimeout(ctx, opts.Verify)
	defer stop()
	delay := initialVerifyDelay
	for vctx.Err() == nil {
		FanOut(vctx, len(rows), opts.Workers, func(i int) {
			if rows[i].Verification.Status == VerifyVerified {
				return
			}
			attempt, cancel := context.WithTimeout(vctx, opts.PerDC)
			defer cancel()
			got, err := target.Observe(attempt, rows[i].Replica)
			if attempt.Err() != nil {
				return
			}
			rows[i].Verification = sanitizeObservation(got, err)
		})
		if !slices.ContainsFunc(rows, func(row FloodReplicaResult) bool {
			return row.Verification.Status != VerifyVerified
		}) || !WaitBackoff(vctx, delay) {
			return
		}
		delay = min(2*delay, maxVerifyDelay)
	}
}

func sanitizeObservation(got Observation, err error) Observation {
	switch got.Status {
	case VerifyUnreachable, VerifyUnverified:
		return Observation{Status: got.Status, ObservedAt: got.ObservedAt}
	case VerifyVerified:
		if err == nil && len(got.Residual) == 0 && !got.ObservedAt.IsZero() {
			return got
		}
	case VerifyMismatch:
		if err == nil && len(got.Residual) > 0 && !got.ObservedAt.IsZero() {
			return got
		}
	}
	return Observation{Status: VerifyUnverified}
}
