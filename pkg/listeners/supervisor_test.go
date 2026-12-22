package listeners

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type testClock struct {
	mu     sync.Mutex
	now    time.Time
	timers chan *testTimer
	active atomic.Int32
}
type testTimer struct {
	clock *testClock
	delay time.Duration
	ch    chan time.Time
}

func newClock() *testClock {
	return &testClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), timers: make(chan *testTimer, 32)}
}
func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *testClock) Wait(ctx context.Context, d time.Duration) bool {
	timer := &testTimer{clock: c, delay: d, ch: make(chan time.Time, 1)}
	c.active.Add(1)
	defer c.active.Add(-1)
	c.timers <- timer
	select {
	case <-ctx.Done():
		return false
	case <-timer.ch:
		return true
	}
}

func (t *testTimer) fire() {
	t.clock.mu.Lock()
	t.clock.now = t.clock.now.Add(t.delay)
	now := t.clock.now
	t.clock.mu.Unlock()
	t.ch <- now
}

func nextTimer(t *testing.T, c *testClock) *testTimer {
	t.Helper()
	select {
	case timer := <-c.timers:
		return timer
	case <-time.After(2 * time.Second):
		t.Fatal("retry timer not scheduled")
		return nil
	}
}

type testBound struct {
	fail         chan error
	closes       atomic.Int32
	closeErr     error
	closeStarted chan struct{}
	closeRelease chan struct{}
}

func (b *testBound) Done() <-chan error { return b.fail }
func (b *testBound) Close() error {
	b.closes.Add(1)
	if b.closeStarted != nil {
		close(b.closeStarted)
	}
	if b.closeRelease != nil {
		<-b.closeRelease
	}
	return b.closeErr
}

func endpoint(transport string) Endpoint {
	return Endpoint{Service: "dns", Transport: transport, Address: netip.MustParseAddrPort("127.0.0.1:1053"), Enabled: true}
}

func await(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("state transition did not complete")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCappedRetryIsolationLoggingAndRecovery(t *testing.T) {
	clock := newClock()
	var udpAttempts, tcpAttempts atomic.Int32
	var canRecover atomic.Bool
	tcp, udp := &testBound{fail: make(chan error, 1)}, &testBound{fail: make(chan error, 1)}
	var mu sync.Mutex
	var events []Event
	s, err := Start(context.Background(), []Endpoint{endpoint("udp"), endpoint("tcp")}, func(_ context.Context, e Endpoint) (Bound, error) {
		if e.Transport == "tcp" {
			tcpAttempts.Add(1)
			return tcp, nil
		}
		n := udpAttempts.Add(1)
		if canRecover.Load() {
			return udp, nil
		}
		code := syscall.EADDRINUSE
		if n == 2 {
			code = syscall.EACCES
		}
		return nil, &net.OpError{Op: "listen", Net: e.Network(), Err: code}
	}, Options{Clock: clock, Jitter: func() float64 { return .5 }, Event: func(e Event) { mu.Lock(); events = append(events, e); mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, delay := range []int{5, 10, 20, 40, 60, 60, 60} {
		timer := nextTimer(t, clock)
		if timer.delay != time.Duration(delay)*time.Second {
			t.Fatalf("delay %s, want %ds", timer.delay, delay)
		}
		snapshot := s.Snapshot().Endpoints[0]
		if snapshot.State != "retrying" || snapshot.NextRetry.Sub(clock.Now()) != timer.delay || snapshot.ErrorCode == 0 {
			t.Fatalf("missing failure detail: %+v", snapshot)
		}
		if clock.active.Load() != 1 {
			t.Fatal("duplicate retry worker")
		}
		timer.fire()
	}
	timer := nextTimer(t, clock)
	await(t, func() bool { return s.Snapshot().Readiness == "degraded" })
	if tcpAttempts.Load() != 1 || tcp.closes.Load() != 0 {
		t.Fatal("working endpoint retried/closed")
	}
	canRecover.Store(true)
	timer.fire()
	await(t, func() bool { return s.Snapshot().Readiness == "ready" })
	if clock.active.Load() != 0 {
		t.Fatal("retry timer retained after recovery")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if tcp.closes.Load() != 1 || udp.closes.Load() != 1 {
		t.Fatal("bound endpoints not drained exactly once")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 8 || events[0].Kind != "bind_failed" || events[1].ErrorCode != uint64(syscall.EACCES) || events[len(events)-1].Kind != "recovered" {
		t.Fatalf("unexpected first/changed/summary/recovery events: %+v", events)
	}
}

func TestRetryJitterHardCap(t *testing.T) {
	for _, row := range []struct {
		failures uint64
		jitter   float64
		want     time.Duration
	}{
		{1, 0, 4 * time.Second},
		{1, 1, 6 * time.Second},
		{4, 0, 32 * time.Second},
		{5, 0, 48 * time.Second},
		{5, 1, 60 * time.Second},
		{1000, 1, 60 * time.Second},
	} {
		if got := retryDelay(row.failures, row.jitter); got != row.want {
			t.Fatalf("retryDelay(%d,%f)=%s", row.failures, row.jitter, got)
		}
	}
}

func TestUnexpectedFailureAndStopDuringRetry(t *testing.T) {
	clock := newClock()
	bound := &testBound{fail: make(chan error, 1)}
	var attempts atomic.Int32
	s, err := Start(context.Background(), []Endpoint{endpoint("tcp")}, func(context.Context, Endpoint) (Bound, error) {
		attempts.Add(1)
		return bound, nil
	}, Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return s.Snapshot().Readiness == "ready" })
	bound.fail <- errors.New("injected accept failure")
	nextTimer(t, clock)
	if bound.closes.Load() != 1 {
		t.Fatal("failed listener not closed")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if clock.active.Load() != 0 || attempts.Load() != 1 || s.Snapshot().Readiness != "unavailable" {
		t.Fatal("stop retained retry or published readiness")
	}
}

func TestCancelledBindCannotPublishAndDrainFailureIsTerminal(t *testing.T) {
	for _, drainFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "obsolete-bind", true: "failed-drain"}[drainFails], func(t *testing.T) {
			bound := &testBound{fail: make(chan error, 1)}
			if drainFails {
				bound.closeErr = errors.New("drain timeout")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			entered, release := make(chan struct{}), make(chan struct{})
			var attempts atomic.Int32
			s, err := Start(ctx, []Endpoint{endpoint("tcp")}, func(context.Context, Endpoint) (Bound, error) {
				attempts.Add(1)
				close(entered)
				<-release
				return bound, nil
			}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			<-entered
			if !drainFails {
				cancel()
			}
			close(release)
			if drainFails {
				await(t, func() bool { return s.Snapshot().Readiness == "ready" })
				bound.fail <- errors.New("listener died")
			}
			err = s.Wait()
			if (err != nil) != drainFails || attempts.Load() != 1 || bound.closes.Load() != 1 || s.Snapshot().Readiness != "unavailable" {
				t.Fatalf("unsafe terminal state: err=%v health=%+v", err, s.Snapshot())
			}
		})
	}
}

func TestValidationAndPeerPolicy(t *testing.T) {
	for _, e := range []Endpoint{
		{Service: "dns", Enabled: true, Transport: "tcp", Address: netip.MustParseAddrPort("127.0.0.1:0")},
		{Service: "dns", Enabled: true, Transport: "tcp", Address: netip.MustParseAddrPort("0.0.0.0:1053")},
		{Service: "dns", Enabled: true, Transport: "udp", Address: netip.MustParseAddrPort("[ff02::1]:1053")},
	} {
		if Validate([]Endpoint{e}) == nil {
			t.Fatalf("invalid endpoint accepted: %+v", e)
		}
	}
	if Validate([]Endpoint{endpoint("tcp"), endpoint("tcp")}) == nil {
		t.Fatal("duplicate accepted")
	}
	e := endpoint("tcp")
	if !e.Allows(&net.TCPAddr{IP: net.ParseIP("127.0.0.2"), Port: 1234}) || e.Allows(&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234}) {
		t.Fatal("loopback policy")
	}
	e.AllowedClients = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	if e.Allows(&net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 1234}) {
		t.Fatal("allowlist bypass")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var calls atomic.Int32
	if _, err := Start(ctx, []Endpoint{endpoint("tcp")}, func(context.Context, Endpoint) (Bound, error) { calls.Add(1); return nil, nil }, Options{}); !errors.Is(err, context.Canceled) || calls.Load() != 0 {
		t.Fatal("cancelled startup bound a socket")
	}
}

func TestDisabledEndpointsAndFailureClasses(t *testing.T) {
	disabled := endpoint("tcp")
	disabled.Enabled = false
	var calls atomic.Int32
	s, err := Start(context.Background(), []Endpoint{disabled}, func(context.Context, Endpoint) (Bound, error) { calls.Add(1); return nil, nil }, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 || s.Snapshot().Endpoints[0].State != "disabled" || s.Snapshot().Readiness != "unavailable" {
		t.Fatal("disabled endpoint started")
	}
	for _, code := range []syscall.Errno{syscall.EACCES, syscall.EADDRNOTAVAIL, syscall.EADDRINUSE} {
		c := newClock()
		s, err := Start(context.Background(), []Endpoint{endpoint("tcp")}, func(context.Context, Endpoint) (Bound, error) { return nil, &net.OpError{Op: "listen", Err: code} }, Options{Clock: c})
		if err != nil {
			t.Fatal(err)
		}
		nextTimer(t, c)
		snapshot := s.Snapshot().Endpoints[0]
		if snapshot.State != "retrying" || snapshot.ErrorCode != uint64(code) {
			t.Fatalf("unrecoverable bind class: %+v", snapshot)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEventCallbackPanicDoesNotKillHealthyListener(t *testing.T) {
	c := newClock()
	var attempts atomic.Int32
	bound := &testBound{fail: make(chan error)}
	s, err := Start(context.Background(), []Endpoint{endpoint("tcp")}, func(context.Context, Endpoint) (Bound, error) {
		if attempts.Add(1) == 1 {
			return nil, errors.New("transient bind failure")
		}
		return bound, nil
	}, Options{
		Clock:  c,
		Event:  func(Event) { panic("observer panic") },
		Jitter: func() float64 { panic("jitter panic") },
	})
	if err != nil {
		t.Fatal(err)
	}
	nextTimer(t, c).fire()
	deadline := time.Now().Add(2 * time.Second)
	for s.Snapshot().Readiness != readinessReady {
		if time.Now().After(deadline) {
			t.Fatalf("listener did not recover after observer panic: %+v", s.Snapshot())
		}
		time.Sleep(time.Millisecond)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close after observer panic = %v", err)
	}

	ep := endpoint("tcp")
	var nilTCP *net.TCPAddr
	if ep.Allows(nilTCP) {
		t.Fatal("typed-nil TCPAddr must not be allowed")
	}
	if !ep.Allows(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}) {
		t.Fatal("loopback TCPAddr must be allowed")
	}
}
