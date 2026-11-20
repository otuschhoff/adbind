// Package readrace schedules bounded competing read operations. Callers own
// protocol validation, authorization, candidate admission and result policy.
// It must not be used to replay mutations or replace credential-voting policy.
package readrace

import (
	"context"
	"errors"
	"sync"
	"time"
)

const MaxAttempts = 8

var (
	ErrInvalidOptions = errors.New("invalid read race options")
	ErrNoCandidates   = errors.New("no admitted read candidate")
)

type Result[T any] struct {
	Value    T
	Attempts int
}

func contextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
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
	return run(ctx, next, 2, false, delay, retryable, discard)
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
	type outcome struct {
		value T
		err   error
	}
	results := make(chan outcome, limit)
	var workers sync.WaitGroup
	launched, active := 0, 0
	defer func() {
		cancel()
		workers.Wait()
		close(results)
		for result := range results {
			if discard != nil {
				discard(result.value)
			}
		}
	}()
	launch := func() bool {
		if launched == limit || contextError(ctx) != nil {
			return false
		}
		fn, ok := next()
		if !ok || contextError(ctx) != nil {
			return false
		}
		if fn == nil {
			fn = func(context.Context) (T, error) {
				var zero T
				return zero, ErrInvalidOptions
			}
		}
		launched++
		active++
		workers.Go(func() {
			value, err := fn(ctx)
			results <- outcome{value, err}
		})
		return true
	}
	if immediate {
		for launch() {
		}
	} else {
		launch()
	}
	var timer *time.Timer
	var tick <-chan time.Time
	if !immediate && delay >= 0 {
		timer = time.NewTimer(delay)
		tick = timer.C
		defer timer.Stop()
	}
	var failures []error
	for active > 0 {
		if err := contextError(ctx); err != nil {
			return Result[T]{Attempts: launched}, err
		}
		select {
		case <-ctx.Done():
			return Result[T]{Attempts: launched}, ctx.Err()
		case <-tick:
			tick = nil
			launch()
		case result := <-results:
			active--
			if result.err == nil && contextError(ctx) == nil {
				return Result[T]{Value: result.value, Attempts: launched}, nil
			}
			failures = append(failures, result.err)
			if !immediate && retryable(result.err) {
				launch()
			}
			if discard != nil {
				discard(result.value)
			}
		}
	}
	if err := contextError(ctx); err != nil {
		return Result[T]{Attempts: launched}, err
	}
	if len(failures) == 0 {
		failures = append(failures, ErrNoCandidates)
	}
	return Result[T]{Attempts: launched}, errors.Join(failures...)
}
