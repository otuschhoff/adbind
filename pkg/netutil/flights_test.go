package netutil

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestFlightsProducerBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flights Flights
		start := time.Now()
		_, err, shared := flights.Do(t.Context(), "key", func(ctx context.Context) (any, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) || shared || time.Since(start) != 5*time.Second {
			t.Fatalf("producer budget: elapsed %v, shared %v, error %v", time.Since(start), shared, err)
		}
	})
}

func TestFlightsCloseJoinsLastWaiterCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flights Flights
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cleanup := make(chan struct{})
		defer func() {
			if cleanup != nil {
				close(cleanup)
			}
		}()
		returned := make(chan error, 1)
		go func(release <-chan struct{}) {
			_, err, _ := flights.Do(ctx, "key", func(work context.Context) (any, error) {
				<-work.Done()
				<-release
				return nil, work.Err()
			})
			returned <- err
		}(cleanup)
		synctest.Wait()
		cancel()
		synctest.Wait()
		if lookups, waiters := flights.Snapshot(); lookups != 0 || waiters != 0 {
			t.Fatalf("departed waiter is still pending: %d lookups, %d waiters", lookups, waiters)
		}
		if err := flights.Close(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("close while producer is cleaning up: %v", err)
		}
		_, err, _ := flights.Do(t.Context(), "new", func(context.Context) (any, error) {
			t.Error("closed owner ran new work")
			return nil, nil
		})
		if !errors.Is(err, errFlightsClosed) {
			t.Fatalf("closed owner admitted work: %v", err)
		}
		close(cleanup)
		cleanup = nil
		if err := <-returned; !errors.Is(err, context.Canceled) {
			t.Fatalf("last waiter error: %v", err)
		}
		if err := flights.Close(ctx); err != nil {
			t.Fatalf("drained owner with canceled context: %v", err)
		}
	})
}

func TestFlightsWorkerPanicRecoversAndDrains(t *testing.T) {
	var flights Flights
	val, err, _ := flights.Do(t.Context(), "boom", func(context.Context) (any, error) {
		panic("synthetic daemon flight panic")
	})
	if val != nil || err == nil {
		t.Fatalf("expected error from panicked worker, got (%v, %v)", val, err)
	}
	if closeErr := flights.Close(t.Context()); closeErr != nil {
		t.Fatalf("Close after panicked worker failed: %v", closeErr)
	}
}

func TestFlightsCompletedFlightIsNotReusedByNewCaller(t *testing.T) {
	var flights Flights
	val1, err1, _ := flights.Do(t.Context(), "k", func(context.Context) (any, error) {
		return "first", nil
	})
	if err1 != nil || val1 != "first" {
		t.Fatalf("first Do = (%v, %v)", val1, err1)
	}
	if lookups, waiters := flights.Snapshot(); lookups != 0 || waiters != 0 {
		t.Fatalf("completed flight remained pending: %d lookups, %d waiters", lookups, waiters)
	}
	val2, err2, shared := flights.Do(t.Context(), "k", func(context.Context) (any, error) {
		return "second", nil
	})
	if err2 != nil || val2 != "second" || shared {
		t.Fatalf("second Do = (%v, %v, shared=%t), want (second, nil, false)", val2, err2, shared)
	}
}
