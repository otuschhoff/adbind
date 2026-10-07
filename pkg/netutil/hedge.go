package netutil

import (
	"context"
	"errors"
	"sync"
	"time"
)

type HedgeResult[T any] struct {
	Value    T
	Attempts int
}

var ErrReadAttemptTimeout = errors.New("read attempt deadline exceeded")

// Hedge launches at most two admitted attempts, joining cancellation before
// returning. Discard owns every result other than the successful winner.
func Hedge[T any](ctx context.Context, next func() (func(context.Context) (T, error), bool), delay time.Duration,
	retryable func(error) bool, discard func(T)) (HedgeResult[T], error) {
	ctx, cancel := context.WithCancel(ctx)
	type outcome struct {
		value T
		err   error
	}
	results := make(chan outcome, 2)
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
		if launched == 2 || ctx.Err() != nil {
			return false
		}
		fn, ok := next()
		if !ok {
			return false
		}
		launched++
		active++
		workers.Add(1)
		go func() {
			defer workers.Done()
			value, err := fn(ctx)
			results <- outcome{value, err}
		}()
		return true
	}
	launch()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var tick <-chan time.Time = timer.C
	if delay < 0 {
		tick = nil
	}
	var failures []error
	for active > 0 {
		select {
		case <-ctx.Done():
			return HedgeResult[T]{Attempts: launched}, ctx.Err()
		case <-tick:
			tick = nil
			launch()
		case result := <-results:
			active--
			if result.err == nil && ctx.Err() == nil {
				return HedgeResult[T]{Value: result.value, Attempts: launched}, nil
			}
			failures = append(failures, result.err)
			if retryable(result.err) {
				launch()
			}
			if discard != nil {
				discard(result.value)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return HedgeResult[T]{Attempts: launched}, err
	}
	if len(failures) == 0 {
		failures = append(failures, errors.New("no admitted read candidate"))
	}
	return HedgeResult[T]{Attempts: launched}, errors.Join(failures...)
}
