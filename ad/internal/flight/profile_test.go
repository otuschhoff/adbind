package flight

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestProfileBudgetPropagationAndWaiterIsolation(t *testing.T) {
	group := New(observe.Hooks{})
	defer func() {
		if err := group.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	ctx := operationbudget.With(t.Context(), 30*time.Second)
	entered, release := make(chan struct{}), make(chan struct{})
	fn := func(work context.Context) (any, error) {
		deadline, ok := work.Deadline()
		if !ok || time.Until(deadline) <= Timeout || operationbudget.Timeout(work, 0) != 30*time.Second {
			t.Error("default shared producer hid a five-second ceiling or lost scoped budget")
		}
		close(entered)
		<-release
		return "result", work.Err()
	}
	canceled, cancel := context.WithCancel(ctx)
	results := make(chan error, 2)
	go func() { _, err, _ := group.Do(canceled, "same", fn); results <- err }()
	<-entered
	go func() { _, err, _ := group.Do(ctx, "same", fn); results <- err }()
	until := time.Now().Add(time.Second)
	for {
		_, waiters := group.Snapshot()
		if waiters == 2 {
			break
		}
		if time.Now().After(until) {
			close(release)
			t.Fatal("second waiter failed to join")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-results; !errors.Is(err, context.Canceled) {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if err := <-results; err != nil {
		t.Fatal("canceled waiter killed another borrower's work", err)
	}
}

func TestDifferentProfilesDoNotBorrowShortProducerLifetime(t *testing.T) {
	group := New(observe.Hooks{})
	var workers sync.WaitGroup
	for _, timeout := range []time.Duration{time.Second, 30 * time.Second} {
		workers.Go(func() {
			ctx := operationbudget.With(t.Context(), timeout)
			_, err, _ := group.Do(ctx, "same", func(work context.Context) (any, error) {
				deadline, ok := work.Deadline()
				if !ok || time.Until(deadline) > timeout || time.Until(deadline) < timeout/2 {
					t.Error("producer inherited another profile's budget")
				}
				time.Sleep(10 * time.Millisecond)
				return nil, nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
	if err := group.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestExplicitProducerBudgetIsNotBroadenedByProfile(t *testing.T) {
	group := NewWithTimeout(observe.Hooks{}, time.Second)
	ctx := operationbudget.With(t.Context(), 30*time.Second)
	if _, err, _ := group.Do(ctx, "key", func(work context.Context) (any, error) {
		deadline, ok := work.Deadline()
		if !ok || time.Until(deadline) > time.Second {
			t.Error("profile changed explicit owner budget")
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := group.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}
