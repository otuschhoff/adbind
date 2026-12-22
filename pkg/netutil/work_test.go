package netutil

import (
	"context"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestWorkBoundsAndDrain(t *testing.T) {
	work := NewWork(Limits{MaxConnections: 1, MaxWorkers: 1, MaxBytes: 4, ShutdownTimeout: time.Second})
	left, right := net.Pipe()
	defer func() {
		if err := right.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	if !work.Add(left) || work.Add(right) {
		t.Fatal("connection limit")
	}
	if work.Acquire(5) || !work.Acquire(4) || work.Acquire(0) {
		t.Fatal("worker/byte limit")
	}
	work.Stop()
	if work.Add(right) || work.Acquire(1) {
		t.Fatal("admitted after stop")
	}
	work.Release(4)
	work.Remove(left)
	if err := work.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := work.Wait(); err != nil {
		t.Fatal(err)
	}
	connections, workers, size := work.Snapshot()
	if connections != 0 || workers != 0 || size != 0 {
		t.Fatalf("leaked resources: %d %d %d", connections, workers, size)
	}
	status := work.Admission()
	if !status.Stopped || status.RejectedConnections != 2 || status.RejectedWork != 3 || status.QueueDepth != 0 {
		t.Fatalf("admission counters: %+v", status)
	}
}

func TestWorkReportsShutdownTimeout(t *testing.T) {
	work := NewWork(Limits{ShutdownTimeout: time.Millisecond})
	work.Acquire(1)
	if err := work.Wait(); err == nil {
		t.Fatal("uncooperative worker hidden")
	}
	work.Release(1)
	select {
	case <-work.done:
	case <-time.After(time.Second):
		t.Fatal("released worker did not complete shutdown")
	}
	if err := work.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestWorkWaitAlreadyComplete(t *testing.T) {
	work := NewWork(Limits{ShutdownTimeout: time.Nanosecond})
	work.Stop()
	<-work.done
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for range 100 {
		if err := work.Wait(); err != nil {
			t.Fatalf("completed work reported a new timeout: %v", err)
		}
		if err := work.WaitContext(canceled); err != nil {
			t.Fatalf("completed work WaitContext with canceled ctx failed: %v", err)
		}
	}
}

func TestWorkZeroValueDoesNotPanic(t *testing.T) {
	var zero Work
	left, right := net.Pipe()
	defer func() {
		_ = left.Close()
		_ = right.Close()
	}()
	if zero.Add(left) {
		t.Fatal("zero Work must not admit connections")
	}
	zero.Remove(left)
	if zero.Acquire(1) {
		t.Fatal("zero Work must not admit work")
	}
	zero.Release(1)
	zero.Stop()
	if err := zero.Wait(); err != nil {
		t.Fatalf("zero Work.Wait = %v", err)
	}
	if err := zero.WaitContext(t.Context()); err != nil {
		t.Fatalf("zero Work.WaitContext = %v", err)
	}
	if !zero.Admission().Stopped {
		t.Fatal("zero Work.Admission().Stopped = false, want true")
	}
}

type panicCloseConn struct {
	net.Conn
}

func (*panicCloseConn) Close() error { panic("synthetic conn close panic") }

func TestWorkPanickingConnCloseDoesNotDeadlock(t *testing.T) {
	work := NewWork(Limits{ShutdownTimeout: time.Second})
	conn := &panicCloseConn{}
	if !work.Add(conn) {
		t.Fatal("failed to add panicking conn")
	}
	work.Stop()
	work.Remove(conn)
	if err := work.Wait(); err != nil {
		t.Fatalf("Wait after panicking conn close = %v", err)
	}
}

func TestFlightsCancelOnlyLastWaiterAndDrain(t *testing.T) {
	var flights Flights
	entered := make(chan struct{})
	exited := make(chan struct{})
	firstCtx, cancelFirst := context.WithCancel(context.Background())
	defer cancelFirst()
	secondCtx, cancelSecond := context.WithCancel(context.Background())
	defer cancelSecond()
	first := make(chan error, 1)
	second := make(chan error, 1)
	fn := func(ctx context.Context) (any, error) {
		close(entered)
		defer close(exited)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	go func() { _, err, _ := flights.Do(firstCtx, "query", fn); first <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("flight not started")
	}
	go func() { _, err, _ := flights.Do(secondCtx, "query", fn); second <- err }()
	budget, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for {
		_, waiters := flights.Snapshot()
		joined := waiters == 2
		if joined {
			break
		}
		select {
		case <-budget.Done():
			t.Fatal("second waiter not joined")
		default:
			runtime.Gosched()
		}
	}
	cancelFirst()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-budget.Done():
		t.Fatal("waiter stuck")
	}
	select {
	case <-exited:
		t.Fatal("one waiter cancelled unrelated query")
	default:
	}
	cancelSecond()
	select {
	case err := <-second:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-budget.Done():
		t.Fatal("last waiter stuck")
	}
	select {
	case <-exited:
	default:
		t.Fatal("last waiter returned before drain")
	}
	if lookups, waiters := flights.Snapshot(); lookups != 0 || waiters != 0 {
		t.Fatal("flight leaked")
	}
}
