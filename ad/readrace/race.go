// Package readrace schedules bounded competing read operations. Callers own
// protocol validation, authorization, candidate admission and result policy.
// It must not be used to replay mutations or replace credential-voting policy.
package readrace

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// MaxAttempts bounds the number of reads Immediate can launch.
const MaxAttempts = 8

var (
	// ErrInvalidOptions indicates invalid scheduler inputs or an admitted nil attempt.
	ErrInvalidOptions = errors.New("invalid read race options")
	// ErrNoCandidates indicates that no read attempt was admitted.
	ErrNoCandidates = errors.New("no admitted read candidate")
)

// Result contains the winning value, if any, and the number of launched attempts.
type Result[T any] struct {
	Value    T
	Attempts int
}

func contextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve the original cancellation or deadline error.
	}
	// Deadline callbacks may not have run when a competing timer becomes ready.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// Immediate starts all supplied attempts without a scheduling delay, selects
// the first successful complete value, cancels losers and joins all workers.
// A successful empty value is still a success. Errors are joined if none wins.
// Absolute deadlines guard admission and publication even before cancellation
// callbacks run. Attempt functions must honor cancellation. Discard owns every nonwinner,
// including values returned with an error; the caller owns the winning value.
func Immediate[T any](ctx context.Context, attempts []func(context.Context) (T, error), discard func(T)) (Result[T], error) {
	if len(attempts) > MaxAttempts {
		return Result[T]{}, ErrInvalidOptions
	}
	for _, attempt := range attempts {
		if attempt == nil {
			return Result[T]{}, ErrInvalidOptions
		}
	}
	next := 0
	return run(ctx, func() (func(context.Context) (T, error), bool) {
		if next == len(attempts) {
			return nil, false
		}
		attempt := attempts[next]
		next++
		return attempt, true
	}, len(attempts), true, 0, func(error) bool { return true }, discard)
}

// Hedge launches at most two admitted attempts and joins canceled losers.
// Negative delay disables the timed hedge, not failover after a retryable
// failure. Admission and retry classification remain caller policy.
func Hedge[T any](ctx context.Context, next func() (func(context.Context) (T, error), bool), delay time.Duration,
	retryable func(error) bool, discard func(T),
) (Result[T], error) {
	if retryable == nil {
		return Result[T]{}, ErrInvalidOptions
	}
	const hedgeAttemptLimit = 2
	return run(ctx, next, hedgeAttemptLimit, false, delay, retryable, discard)
}

func run[T any](ctx context.Context, next func() (func(context.Context) (T, error), bool), limit int, immediate bool,
	delay time.Duration, retryable func(error) bool, discard func(T),
) (Result[T], error) {
	if ctx == nil || next == nil {
		return Result[T]{}, ErrInvalidOptions
	}
	if err := contextError(ctx); err != nil {
		return Result[T]{}, err
	}
	ctx, cancel := context.WithCancel(ctx)
	r := runner[T]{next: next, results: make(chan outcome[T], limit), discard: discard}
	defer func() {
		cancel()
		r.drain()
	}()
	if immediate {
		for r.launch(ctx) {
		}
	} else {
		r.launch(ctx)
	}
	var tick <-chan time.Time
	if !immediate && delay >= 0 {
		timer := time.NewTimer(delay)
		tick = timer.C
		defer timer.Stop()
	}
	return r.collect(ctx, tick, immediate, retryable)
}

type outcome[T any] struct {
	value T
	err   error
}

type runner[T any] struct {
	next     func() (func(context.Context) (T, error), bool)
	results  chan outcome[T]
	discard  func(T)
	workers  sync.WaitGroup
	launched int
	active   int
}

func (r *runner[T]) launch(ctx context.Context) bool {
	if r.launched == cap(r.results) || contextError(ctx) != nil {
		return false
	}
	fn, ok := r.next()
	if !ok || contextError(ctx) != nil {
		return false
	}
	r.launched++
	r.active++
	r.workers.Go(func() {
		var result outcome[T]
		defer func() {
			if recovered := recover(); recovered != nil {
				var zero T
				result.value = zero
				result.err = fmt.Errorf("read race attempt panicked: %v", recovered)
			}
			// One slot per possible launch lets all workers report before drain.
			r.results <- result
		}()
		if fn == nil {
			result.err = ErrInvalidOptions
			return
		}
		result.value, result.err = fn(ctx)
	})
	return true
}

func (r *runner[T]) drain() {
	r.workers.Wait()
	close(r.results)
	for result := range r.results {
		r.discardValue(result.value)
	}
}

func (r *runner[T]) discardValue(value T) {
	if r.discard == nil {
		return
	}
	defer func() { _ = recover() }()
	r.discard(value)
}

func (r *runner[T]) collect(ctx context.Context, tick <-chan time.Time, immediate bool, retryable func(error) bool) (Result[T], error) {
	var failures []error
	for r.active > 0 {
		if err := contextError(ctx); err != nil {
			return Result[T]{Attempts: r.launched}, err
		}
		select {
		case <-ctx.Done():
			return Result[T]{Attempts: r.launched}, ctx.Err() //nolint:wrapcheck // Preserve the original context error.
		case <-tick:
			tick = nil
			r.launch(ctx)
		case result := <-r.results:
			if out, done, err := r.handleOutcome(ctx, result, immediate, retryable, &failures); done {
				return out, err
			}
		}
	}
	if err := contextError(ctx); err != nil {
		return Result[T]{Attempts: r.launched}, err
	}
	if len(failures) == 0 {
		failures = append(failures, ErrNoCandidates)
	}
	return Result[T]{Attempts: r.launched}, errors.Join(failures...)
}

func (r *runner[T]) handleOutcome(ctx context.Context, result outcome[T], immediate bool, retryable func(error) bool, failures *[]error) (Result[T], bool, error) {
	r.active--
	if result.err == nil {
		if err := contextError(ctx); err != nil {
			r.discardValue(result.value)
			return Result[T]{Attempts: r.launched}, true, err
		}
		return Result[T]{Value: result.value, Attempts: r.launched}, true, nil
	}
	*failures = append(*failures, result.err)
	if !immediate && retryable(result.err) {
		r.launch(ctx)
	}
	r.discardValue(result.value)
	return Result[T]{}, false, nil
}
