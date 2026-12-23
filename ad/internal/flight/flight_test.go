package flight

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
)

func TestDistinctWorkLimitKeepsCoalescing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		group := NewWithTimeoutAndLimit(observe.Hooks{}, time.Minute, 1)
		release := make(chan struct{})
		done := make(chan error, 2)
		go func() {
			_, err, _ := group.Do(t.Context(), "first", func(context.Context) (any, error) {
				<-release
				return nil, nil
			})
			done <- err
		}()
		synctest.Wait()
		if _, err, _ := group.Do(t.Context(), "second", func(context.Context) (any, error) { return nil, nil }); !errors.Is(err, ErrCapacity) {
			t.Fatalf("distinct work limit: %v", err)
		}
		go func() {
			_, err, shared := group.Do(t.Context(), "first", func(context.Context) (any, error) {
				t.Error("duplicate worker started")
				return nil, nil
			})
			if !shared {
				t.Error("existing work was not shared")
			}
			done <- err
		}()
		synctest.Wait()
		close(release)
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestCompletionWaitsForOwnedWorkBookkeeping(t *testing.T) {
	observed, release := make(chan struct{}), make(chan struct{})
	group := New(observe.Hooks{Observe: func(context.Context, observe.Event) {
		close(observed)
		<-release
	}})
	done := make(chan error, 1)
	go func() {
		_, err, _ := group.Do(t.Context(), "key", func(context.Context) (any, error) {
			return "result", nil
		})
		done <- err
	}()
	<-observed
	group.mu.Lock()
	current := group.pending["key"]
	close(release)
	if current == nil {
		group.mu.Unlock()
		t.Fatal("work disappeared before bookkeeping completed", <-done)
	}
	select {
	case <-current.done:
		t.Error("completion published before owned-work bookkeeping")
	case <-time.After(20 * time.Millisecond):
	}
	group.mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := group.Close(ctx); err != nil {
		t.Fatal("returned operation was not fully drained", err)
	}
}

func TestWaiterCancellationAndResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var group Group
		ctx, cancel := context.WithCancel(t.Context())
		first, second := make(chan error, 1), make(chan error, 1)
		finish := make(chan struct{})
		started := make(chan context.Context, 1)
		worker := func(ctx context.Context) (any, error) {
			started <- ctx
			<-finish
			return "result", ctx.Err()
		}
		go func() { _, err, _ := group.Do(ctx, "key", worker); first <- err }()
		workerCtx := <-started
		go func() {
			result, err, shared := group.Do(t.Context(), "key", worker)
			if result != "result" || !shared {
				t.Error("shared result lost", result, shared)
			}
			second <- err
		}()
		synctest.Wait()
		if lookups, waiters := group.Snapshot(); lookups != 1 || waiters != 2 {
			t.Fatal("work did not coalesce", lookups, waiters)
		}
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) || workerCtx.Err() != nil {
			t.Fatal("one caller canceled shared work", err, workerCtx.Err())
		}
		close(finish)
		if err := <-second; err != nil {
			t.Fatal(err)
		}
		if err := group.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLastWaiterJoinsWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var group Group
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		exited := make(chan struct{})
		go func() {
			_, err, _ := group.Do(ctx, "key", func(ctx context.Context) (any, error) {
				<-ctx.Done()
				time.Sleep(time.Second)
				close(exited)
				return nil, ctx.Err()
			})
			result <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		select {
		case <-exited:
		default:
			t.Fatal("last waiter escaped worker drain")
		}
		if lookups, waiters := group.Snapshot(); lookups != 0 || waiters != 0 {
			t.Fatal("leaked flight", lookups, waiters)
		}
	})
}

func TestIndependentOwnersAndBoundedClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var first, second Group
		block := make(chan struct{})
		firstResult, secondResult := make(chan error, 1), make(chan error, 1)
		var contexts [2]context.Context
		for i, owner := range []*Group{&first, &second} {
			go func() {
				_, err, _ := owner.Do(t.Context(), "same-key", func(ctx context.Context) (any, error) {
					contexts[i] = ctx
					if i == 0 {
						<-block
					} else {
						<-ctx.Done()
					}
					return nil, ctx.Err()
				})
				if i == 0 {
					firstResult <- err
				} else {
					secondResult <- err
				}
			}()
		}
		synctest.Wait()
		cleanup, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := first.Close(cleanup); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("uncooperative worker hidden", err)
		}
		if contexts[0].Err() == nil || contexts[1].Err() != nil {
			t.Fatal("close changed another owner's context")
		}
		if _, err, _ := first.Do(t.Context(), "other", func(context.Context) (any, error) {
			t.Error("closed owner executed work")
			return nil, nil
		}); !errors.Is(err, ErrClosed) {
			t.Fatal("closed owner admitted work", err)
		}
		close(block)
		if err := <-firstResult; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if err := first.Close(t.Context()); err != nil {
			t.Fatal("repeated close did not finish drain", err)
		}
		if err := second.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-secondResult; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestBudgetErrorsAndDiagnostics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		want := errors.New("private failure text")
		var events []observe.Event
		group := New(observe.Hooks{Observe: func(_ context.Context, event observe.Event) {
			events = append(events, event)
		}})
		result, err, shared := group.Do(t.Context(), "secret-key", func(ctx context.Context) (any, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != Timeout {
				t.Error("total budget changed", deadline, ok)
			}
			return nil, want
		})
		if result != nil || err != want || shared { //nolint:errorlint // This assertion requires exact error identity.
			t.Fatal("authoritative error changed", result, err, shared)
		}
		if closeErr := group.Close(t.Context()); closeErr != nil {
			t.Fatal(closeErr)
		}
		if len(events) != 1 || events[0].Operation != "shared_work" || events[0].Outcome != observe.Failed {
			t.Fatal("instance observation lost", events)
		}
		var timed Group
		_, err, _ = timed.Do(t.Context(), "timeout", func(ctx context.Context) (any, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("operation budget was not enforced", err)
		}
	})
}

func TestCanceledAdmissionAndConcurrentClose(t *testing.T) {
	var group Group
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err, _ := group.Do(ctx, "unused", func(context.Context) (any, error) {
		t.Error("canceled caller started work")
		return nil, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for range 20 {
		workers.Go(func() {
			if err := group.Close(ctx); err != nil {
				t.Error("idle close must already be drained", err)
			}
		})
	}
	workers.Wait()
}

func TestCloseTracksDepartedLastWaiterAndReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var group Group
		firstCtx, cancel := context.WithCancel(t.Context())
		firstResult, secondResult := make(chan error, 1), make(chan error, 1)
		release := make(chan struct{})
		go func() {
			_, err, _ := group.Do(firstCtx, "key", func(ctx context.Context) (any, error) {
				<-release
				return nil, ctx.Err()
			})
			firstResult <- err
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		if lookups, waiters := group.Snapshot(); lookups != 0 || waiters != 0 {
			t.Fatal("last waiter did not retire its lookup", lookups, waiters)
		}
		go func() {
			_, err, _ := group.Do(t.Context(), "key", func(ctx context.Context) (any, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			})
			secondResult <- err
		}()
		synctest.Wait()
		cleanup, stop := context.WithCancel(t.Context())
		stop()
		if err := group.Close(cleanup); !errors.Is(err, context.Canceled) {
			t.Fatal("departed last waiter's worker escaped owner drain", err)
		}
		if err := <-secondResult; !errors.Is(err, context.Canceled) {
			t.Fatal("replacement worker was not canceled", err)
		}
		select {
		case err := <-firstResult:
			t.Fatal("last waiter returned before its worker finished", err)
		default:
		}
		close(release)
		if err := <-firstResult; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if err := group.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestWorkerPanicRecoversAndDrainsCleanly(t *testing.T) {
	var group Group
	val, err, _ := group.Do(t.Context(), "boom", func(context.Context) (any, error) {
		panic("synthetic worker panic")
	})
	if val != nil || err == nil {
		t.Fatalf("expected error from panicked worker, got (%v, %v)", val, err)
	}
	if closeErr := group.Close(t.Context()); closeErr != nil {
		t.Fatalf("Close after panicked worker failed: %v", closeErr)
	}

	var nilGroup *Group
	var nilCtx context.Context
	if l, w := nilGroup.Snapshot(); l != 0 || w != 0 {
		t.Fatalf("nilGroup.Snapshot() = (%d, %d), want (0, 0)", l, w)
	}
	if _, err, _ := nilGroup.Do(t.Context(), "k", func(context.Context) (any, error) { return nil, nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("nilGroup.Do = %v, want ErrClosed", err)
	}
	if _, err, _ := (&Group{}).Do(nilCtx, "k", func(context.Context) (any, error) { return nil, nil }); err == nil {
		t.Fatal("expected error on nil context Do")
	}
	if _, err, _ := (&Group{}).Do(t.Context(), "k", nil); err == nil {
		t.Fatal("expected error on nil callback Do")
	}
	if err := nilGroup.Close(nilCtx); err != nil {
		t.Fatalf("nilGroup.Close(nilCtx) = %v, want nil", err)
	}
}
