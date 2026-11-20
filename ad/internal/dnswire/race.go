package dnswire

import (
	"context"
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
	if err := ContextError(parent); err != nil {
		return err
	}
	if concurrent < 1 {
		return ErrCapacity
	}
	ctx, cancel := context.WithCancel(parent)
	jobs := make(chan Target, concurrent)
	results := make(chan Result, len(targets))
	var workers sync.WaitGroup
	defer func() {
		cancel()
		close(jobs)
		workers.Wait()
		if cause := ContextError(parent); cause != nil {
			err = cause
		}
	}()
	for range min(len(targets), concurrent) {
		workers.Go(func() {
			for target := range jobs {
				if ContextError(ctx) != nil {
					return
				}
				results <- attempt(ctx, target)
			}
		})
	}
	pending := append([]Target(nil), targets...)
	active, completed := 0, 0
	for completed < len(targets) {
		if err := ContextError(ctx); err != nil {
			return err
		}
		var earliest time.Time
		if active < concurrent {
			index := -1
			now := time.Now()
			for position, target := range pending {
				var due time.Time
				if ready != nil {
					due = ready(target)
				}
				if !due.After(now) {
					index = position
					break
				}
				if earliest.IsZero() || due.Before(earliest) {
					earliest = due
				}
			}
			if index >= 0 {
				jobs <- pending[index]
				copy(pending[index:], pending[index+1:])
				pending = pending[:len(pending)-1]
				active++
				continue
			}
		}
		var timer *time.Timer
		var due <-chan time.Time
		if !earliest.IsZero() {
			timer = time.NewTimer(time.Until(earliest))
			due = timer.C
		}
		var result Result
		received := false
		select {
		case result = <-results:
			received = true
		case <-ctx.Done():
		case <-due:
		}
		if timer != nil {
			timer.Stop()
		}
		if cause := ContextError(ctx); cause != nil {
			return cause
		}
		if received {
			active--
			completed++
			if accept(result) {
				return nil
			}
		}
	}
	return nil
}
