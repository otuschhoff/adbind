package dnswire

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestRaceBoundsAndWinnerDrain(t *testing.T) {
	targets := make([]int, 16)
	for index := range targets {
		targets[index] = index
	}
	var active, maximum, total atomic.Int32
	started := make(chan int, len(targets))
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- Race(ctx, targets, 3, nil, func(work context.Context, target int) int {
			count := active.Add(1)
			defer active.Add(-1)
			total.Add(1)
			for prior := maximum.Load(); count > prior; prior = maximum.Load() {
				if maximum.CompareAndSwap(prior, count) {
					break
				}
			}
			started <- target
			if target == 0 {
				select {
				case <-release:
				case <-work.Done():
				}
			} else {
				<-work.Done()
			}
			return target
		}, func(target int) bool { return target == 0 })
	}()
	for range 3 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("bounded workers did not start")
		}
	}
	if active.Load() != 3 || maximum.Load() != 3 || total.Load() != 3 {
		t.Fatal("exact worker threshold exceeded", active.Load(), maximum.Load(), total.Load())
	}
	close(release)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("winner did not cancel/drain workers")
	}
	if active.Load() != 0 || total.Load() != 3 {
		t.Fatal("returned before drain or dispatched after winner", active.Load(), total.Load())
	}
}

func TestRaceReadinessDoesNotReserveWorker(t *testing.T) {
	due := time.Now().Add(time.Hour)
	err := Race(t.Context(), []int{0, 1}, 1, func(target int) time.Time {
		if target == 0 {
			return due
		}
		return time.Time{}
	}, func(_ context.Context, target int) int {
		if target != 1 {
			t.Error("delayed target consumed the only worker")
		}
		return target
	}, func(target int) bool { return target == 1 })
	if err != nil {
		t.Fatal(err)
	}
}

func TestRaceDelayedOnlyAndCanceledPendingWork(t *testing.T) {
	t.Run("due", func(t *testing.T) {
		due := time.Now().Add(2 * time.Millisecond)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := Race(ctx, []int{1}, 1, func(int) time.Time { return due },
			func(context.Context, int) bool { return !time.Now().Before(due) }, func(ready bool) bool {
				if !ready {
					t.Error("attempt started before its exact readiness threshold")
				}
				return true
			})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Millisecond)
		defer cancel()
		err := Race(ctx, []int{1}, 1, func(int) time.Time { return time.Now().Add(time.Hour) },
			func(context.Context, int) int {
				t.Error("canceled pending target was attempted")
				return 1
			}, func(int) bool {
				t.Error("canceled pending target was accepted")
				return true
			})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("pending readiness lost caller deadline", err)
		}
	})
}

func TestRaceExhaustionAndInvalidAdmission(t *testing.T) {
	received := 0
	err := Race(t.Context(), []int{1, 2, 3}, 2, nil,
		func(_ context.Context, target int) int { return target },
		func(int) bool { received++; return false })
	if err != nil || received != 3 {
		t.Fatal("exhaustion dropped results", err, received)
	}
	err = Race(t.Context(), []int{}, 1, nil,
		func(context.Context, int) int { t.Error("empty attempt"); return 0 },
		func(int) bool { t.Error("empty accept"); return true })
	if err != nil {
		t.Fatal("empty race failed", err)
	}
	err = Race(t.Context(), []int{1}, 0, nil,
		func(context.Context, int) int { t.Error("invalid admission attempted"); return 0 },
		func(int) bool { return true })
	if !errors.Is(err, ErrCapacity) {
		t.Fatal("invalid concurrency not reported", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = Race(ctx, []int{1}, 1, nil,
		func(context.Context, int) int { t.Error("canceled admission attempted"); return 0 },
		func(int) bool { return true })
	if !errors.Is(err, context.Canceled) {
		t.Fatal("canceled admission not reported", err)
	}
}

func TestRaceDeadlineSupersedesLateSuccessAfterDrain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Millisecond)
	defer cancel()
	err := Race(ctx, []int{1}, 1, nil, func(work context.Context, _ int) int {
		<-work.Done()
		return 1
	}, func(int) bool {
		t.Error("late success published")
		return true
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("late success lost deadline", err)
	}
}

type negReadDNSConn struct {
	net.Conn
}

func (*negReadDNSConn) SetDeadline(time.Time) error { return nil }
func (*negReadDNSConn) RemoteAddr() net.Addr        { return &net.UDPAddr{} }
func (*negReadDNSConn) Write(p []byte) (int, error) { return len(p), nil }
func (*negReadDNSConn) Read([]byte) (int, error)    { return -1, nil }
func (*negReadDNSConn) Close() error                { return nil }

func TestRacePanicIsolationAndDNSWireNilGuards(t *testing.T) {
	t.Parallel()

	var accepted atomic.Int32
	err := Race(t.Context(), []int{0, 1}, 2, nil, func(_ context.Context, target int) int {
		if target == 0 {
			panic("synthetic dns attempt panic")
		}
		return target
	}, func(target int) bool {
		accepted.Add(1)
		return target == 1
	})
	if err != nil || accepted.Load() != 1 {
		t.Fatalf("healthy winner lost after sibling panic: err=%v accepted=%d", err, accepted.Load())
	}

	if err := Race(t.Context(), []int{0}, 1, nil, func(context.Context, int) int {
		panic("all targets panicked")
	}, func(int) bool { return true }); err == nil {
		t.Fatal("expected error when all race attempts panic")
	}

	if err := Race[int, int](t.Context(), []int{1}, 1, nil, nil, nil); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("expected ErrInvalidOptions on nil callbacks, got %v", err)
	}

	var nilCtx context.Context
	var nilBudget *Budget
	if nilBudget.Active() != 0 || nilBudget.Capacity() != 0 {
		t.Fatal("nil budget reported capacity")
	}
	if _, err := NewBudget(-1).Acquire(t.Context()); !errors.Is(err, ErrCapacity) {
		t.Fatalf("negative budget acquire = %v, want ErrCapacity", err)
	}
	if _, ok := Policy(nilCtx); ok {
		t.Fatal("nil context returned QueryPolicy")
	}
	q, qErr := Question("dc01.example.test", dnsmessage.TypeA)
	if qErr != nil {
		t.Fatal(qErr)
	}
	if _, err := Exchange(nilCtx, "127.0.0.1:53", q, nil, Limits{}); err == nil {
		t.Fatal("expected error on nil context Exchange")
	}
	if _, err := Exchange(t.Context(), "127.0.0.1:53", q, func(context.Context, string, string) (net.Conn, error) {
		return &negReadDNSConn{}, nil
	}, Limits{MessageBytes: 512}); err == nil {
		t.Fatal("expected error on negative UDP Read count")
	}
}
