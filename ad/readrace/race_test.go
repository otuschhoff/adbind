package readrace

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type delayedDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (ctx delayedDeadlineContext) Deadline() (time.Time, bool) { return ctx.deadline, true }

func TestDeadlineDoesNotDependOnCancellationCallback(t *testing.T) {
	for _, mode := range []string{"admission", "slow admission", "winner", "retry", "hedge"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				delay := 30 * time.Millisecond
				if mode == "admission" {
					delay = -time.Second
				}
				ctx := delayedDeadlineContext{Context: context.Background(), deadline: time.Now().Add(delay)}
				var admitted, calls, discarded atomic.Int32
				result, err := Hedge(ctx, func() (func(context.Context) (int, error), bool) {
					admitted.Add(1)
					if mode == "slow admission" {
						time.Sleep(50 * time.Millisecond)
					}
					return func(ctx context.Context) (int, error) {
						calls.Add(1)
						if mode == "hedge" {
							<-ctx.Done()
							return 1, ctx.Err()
						}
						time.Sleep(50 * time.Millisecond)
						if mode == "retry" {
							return 1, errors.New("retryable fixture failure")
						}
						return 1, nil
					}, true
				}, 100*time.Millisecond, func(error) bool { return true }, func(int) { discarded.Add(1) })
				want := int32(1)
				if mode == "admission" || mode == "slow admission" {
					want = 0
				}
				wantAdmission := want
				if mode == "slow admission" {
					wantAdmission = 1
				}
				if ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) || result.Value != 0 ||
					result.Attempts != int(want) || admitted.Load() != wantAdmission || calls.Load() != want || discarded.Load() != want {
					t.Fatal("deadline admitted or published a late result", mode, result, err, admitted.Load(), calls.Load(), discarded.Load())
				}
			})
		})
	}
}

func TestImmediateStartsCancelsJoinsAndDiscards(t *testing.T) {
	started := make(chan int, 3)
	release := make(chan struct{})
	var stopped, discarded atomic.Int32
	attempts := make([]func(context.Context) (int, error), 3)
	for i := range attempts {
		attempts[i] = func(ctx context.Context) (int, error) {
			started <- i
			if i == 1 {
				<-release
				return 0, nil // Empty values must win too.
			}
			<-ctx.Done()
			stopped.Add(1)
			return i, ctx.Err()
		}
	}
	go func() {
		for range 3 {
			<-started
		}
		close(release)
	}()
	result, err := Immediate(t.Context(), attempts, func(int) { discarded.Add(1) })
	if err != nil || result.Value != 0 || result.Attempts != 3 || stopped.Load() != 2 || discarded.Load() != 2 {
		t.Fatal(result, err, stopped.Load(), discarded.Load())
	}
}

func TestImmediateErrorsCancellationAndAdmission(t *testing.T) {
	first, second := errors.New("first"), errors.New("second")
	result, err := Immediate(t.Context(), []func(context.Context) (int, error){
		func(context.Context) (int, error) { return 1, first },
		func(context.Context) (int, error) { return 2, second },
	}, nil)
	if result.Attempts != 2 || !errors.Is(err, first) || !errors.Is(err, second) {
		t.Fatal(result, err)
	}
	for _, attempts := range [][]func(context.Context) (int, error){nil, {nil}, make([]func(context.Context) (int, error), MaxAttempts+1)} {
		if _, err := Immediate(t.Context(), attempts, nil); err == nil {
			t.Fatal("invalid/empty admission accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var calls atomic.Int32
	if _, err := Immediate(ctx, []func(context.Context) (int, error){
		func(context.Context) (int, error) { calls.Add(1); return 1, nil },
	}, nil); !errors.Is(err, context.Canceled) || calls.Load() != 0 {
		t.Fatal(err, calls.Load())
	}
	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	entered := make(chan struct{})
	go func() { <-entered; cancel() }()
	if _, err := Immediate(ctx, []func(context.Context) (int, error){
		func(ctx context.Context) (int, error) { close(entered); <-ctx.Done(); return 1, ctx.Err() },
	}, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestHedgeNilAdmittedFunctionDoesNotPanic(t *testing.T) {
	_, err := Hedge[int](t.Context(), func() (func(context.Context) (int, error), bool) { return nil, true },
		-time.Second, func(error) bool { return false }, nil)
	if !errors.Is(err, ErrInvalidOptions) {
		t.Fatal(err)
	}
}

func TestHedgeRetriesWithoutTimerAndDiscardsFailedValue(t *testing.T) {
	cause := errors.New("retryable read failure")
	var trace []string
	next := func() (func(context.Context) (int, error), bool) {
		switch len(trace) {
		case 0:
			trace = append(trace, "admit first")
			return func(context.Context) (int, error) { return 1, cause }, true
		case 2:
			trace = append(trace, "admit second")
			return func(context.Context) (int, error) { return 2, nil }, true
		default:
			t.Fatal("unexpected admission", trace)
			return nil, false
		}
	}
	result, err := Hedge(t.Context(), next, -time.Second, func(err error) bool {
		trace = append(trace, "classify failure")
		return errors.Is(err, cause)
	}, func(value int) {
		if value != 1 {
			t.Fatalf("discarded value = %d, want 1", value)
		}
		trace = append(trace, "discard first")
	})
	want := []string{"admit first", "classify failure", "admit second", "discard first"}
	if err != nil || result.Value != 2 || result.Attempts != 2 || !slices.Equal(trace, want) {
		t.Fatal(result, err, trace)
	}
}

func TestAttemptPanicConvertedToErrorAndFallsBack(t *testing.T) {
	result, err := Immediate(t.Context(), []func(context.Context) (int, error){
		func(context.Context) (int, error) { panic("boom") },
		func(context.Context) (int, error) { return 42, nil },
	}, nil)
	if err != nil || result.Value != 42 {
		t.Fatalf("expected surviving candidate after panic, got (%+v, %v)", result, err)
	}
}
