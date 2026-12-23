package dnswire

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Race bounds workers and drains their attempts before returning. Owners keep
// response selection, endpoint health, budgets and cache policy outside it.
// A readiness callback gates delayed tiers without consuming worker capacity;
// ready targets keep their supplied order, so owners can interleave tiers.
func Race[Target, Result any](parent context.Context, targets []Target, concurrent int,
	ready func(Target) time.Time, attempt func(context.Context, Target) Result, accept func(Result) bool,
) (err error) {
	if cause := ContextError(parent); cause != nil {
		return cause
	}
	if concurrent < 1 {
		return ErrCapacity
	}
	if len(targets) == 0 {
		return nil
	}
	if attempt == nil || accept == nil {
		return fmt.Errorf("%w: missing DNS race callback", ErrInvalidOptions)
	}
	ctx, cancel := context.WithCancel(parent)
	workerCount := min(len(targets), concurrent)
	jobs := make(chan Target, workerCount)
	results := make(chan raceOutcome[Result], workerCount)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		close(jobs)
		workers.Wait()
		if cause := ContextError(parent); cause != nil {
			err = cause
		}
	}()
	for range workerCount {
		workers.Go(func() { runRaceWorker(ctx, jobs, results, attempt) })
	}
	return scheduleRace(ctx, targets, concurrent, ready, jobs, results, accept)
}

type raceOutcome[Result any] struct {
	value    Result
	panicked any
}

//nolint:nonamedreturns // Recover attempt callback panics without crashing or deadlocking the race scheduler.
func safeRaceAttempt[Target, Result any](ctx context.Context, target Target, attempt func(context.Context, Target) Result) (out raceOutcome[Result]) {
	defer func() {
		if recovered := recover(); recovered != nil {
			out = raceOutcome[Result]{panicked: recovered}
		}
	}()
	return raceOutcome[Result]{value: attempt(ctx, target)}
}

func runRaceWorker[Target, Result any](ctx context.Context, jobs <-chan Target, results chan<- raceOutcome[Result],
	attempt func(context.Context, Target) Result,
) {
	for target := range jobs {
		if ContextError(ctx) != nil {
			return
		}
		out := safeRaceAttempt(ctx, target, attempt)
		select {
		case results <- out:
		case <-ctx.Done():
			return
		}
	}
}

func handleRaceOutcome[Result any](out raceOutcome[Result], accept func(Result) bool, panicErr *error) bool {
	if out.panicked != nil {
		*panicErr = fmt.Errorf("dns race attempt panicked: %v", out.panicked)
		return false
	}
	return accept(out.value)
}

func scheduleRace[Target, Result any](ctx context.Context, targets []Target, concurrent int,
	ready func(Target) time.Time, jobs chan<- Target, results <-chan raceOutcome[Result], accept func(Result) bool,
) error {
	pending := append(make([]Target, 0, len(targets)), targets...)
	active, completed := 0, 0
	var panicErr error
	for completed < len(targets) {
		if err := ContextError(ctx); err != nil {
			return err
		}
		var earliest time.Time
		if active < concurrent {
			index, next := nextReadyTarget(pending, ready)
			if index >= 0 {
				jobs <- pending[index]
				copy(pending[index:], pending[index+1:])
				pending = pending[:len(pending)-1]
				active++
				continue
			}
			earliest = next
		}
		result := waitRaceResult(ctx, results, earliest)
		if cause := ContextError(ctx); cause != nil {
			return cause
		}
		if !result.received {
			continue
		}
		active--
		completed++
		if handleRaceOutcome(result.outcome, accept, &panicErr) {
			return nil
		}
	}
	return panicErr
}

// nextReadyTarget returns the first ready index or, if none is ready, the next deadline.
func nextReadyTarget[Target any](pending []Target, ready func(Target) time.Time) (int, time.Time) {
	var earliest time.Time
	now := time.Now()
	for index, target := range pending {
		var due time.Time
		if ready != nil {
			due = ready(target)
		}
		if !due.After(now) {
			return index, time.Time{}
		}
		if earliest.IsZero() || due.Before(earliest) {
			earliest = due
		}
	}
	return -1, earliest
}

type raceResult[Result any] struct {
	outcome  raceOutcome[Result]
	received bool
}

func waitRaceResult[Result any](ctx context.Context, results <-chan raceOutcome[Result], earliest time.Time) raceResult[Result] {
	var timer *time.Timer
	var due <-chan time.Time
	if !earliest.IsZero() {
		timer = time.NewTimer(time.Until(earliest))
		due = timer.C
		defer timer.Stop()
	}
	select {
	case outcome := <-results:
		return raceResult[Result]{outcome: outcome, received: true}
	case <-ctx.Done():
	case <-due:
	}
	return raceResult[Result]{}
}
