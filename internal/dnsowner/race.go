package dnsowner

import (
	"context"
	"errors"
	"sync"
	"time"
)

func raceContextErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve the resolver's exact cancellation sentinels.
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// race bounds workers and drains their attempts before returning. Owners keep
// response selection, endpoint health, budgets and cache policy outside it.
// A readiness callback gates delayed tiers without consuming worker capacity;
// ready targets keep their supplied order, so owners can interleave tiers.
func race[Target, Result any](parent context.Context, targets []Target, concurrent int,
	ready func(Target) time.Time, attempt func(context.Context, Target) Result, accept func(Result) bool,
) (err error) {
	if parent == nil {
		parent = context.Background()
	}
	if cause := raceContextErr(parent); cause != nil {
		return cause
	}
	if concurrent < 1 {
		return errors.New("DNS race requires positive concurrency")
	}
	if attempt == nil || accept == nil {
		return errors.New("DNS race requires attempt and accept callbacks")
	}
	ctx, cancel := context.WithCancel(parent)
	jobs := make(chan Target, concurrent)
	results := make(chan Result, len(targets))
	var workers sync.WaitGroup
	defer func() {
		cancel()
		close(jobs)
		workers.Wait()
		if cause := raceContextErr(parent); cause != nil {
			err = cause
		}
	}()
	for range min(len(targets), concurrent) {
		workers.Go(func() { runRaceWorker(ctx, jobs, results, attempt) })
	}
	return scheduleRace(ctx, targets, concurrent, ready, jobs, results, accept)
}

func runRaceWorker[Target, Result any](ctx context.Context, jobs <-chan Target, results chan<- Result,
	attempt func(context.Context, Target) Result,
) {
	for target := range jobs {
		if raceContextErr(ctx) != nil {
			return
		}
		results <- attempt(ctx, target)
	}
}

func scheduleRace[Target, Result any](ctx context.Context, targets []Target, concurrent int,
	ready func(Target) time.Time, jobs chan<- Target, results <-chan Result, accept func(Result) bool,
) error {
	pending := append([]Target(nil), targets...)
	active, completed := 0, 0
	for completed < len(targets) {
		if err := raceContextErr(ctx); err != nil {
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
		if cause := raceContextErr(ctx); cause != nil {
			return cause
		}
		if !result.received {
			continue
		}
		active--
		completed++
		if accept(result.value) {
			return nil
		}
	}
	return nil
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
	value    Result
	received bool
}

func waitRaceResult[Result any](ctx context.Context, results <-chan Result, earliest time.Time) raceResult[Result] {
	var timer *time.Timer
	var due <-chan time.Time
	if !earliest.IsZero() {
		timer = time.NewTimer(time.Until(earliest))
		due = timer.C
		defer timer.Stop()
	}
	select {
	case result := <-results:
		return raceResult[Result]{value: result, received: true}
	case <-ctx.Done():
	case <-due:
	}
	return raceResult[Result]{}
}
