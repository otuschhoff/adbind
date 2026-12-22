package logging

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type fixtureSink struct {
	started   chan struct{}
	gate      chan struct{}
	once      sync.Once
	fail      atomic.Int32
	failCause error
	mu        sync.Mutex
	records   []Record
	closed    atomic.Bool
}

func (s *fixtureSink) Write(_ context.Context, record Record) error {
	if s.started != nil {
		s.once.Do(func() { close(s.started) })
	}
	if s.gate != nil {
		<-s.gate // Intentionally emulate an uninterruptible filesystem call.
	}
	if s.fail.Load() > 0 {
		s.fail.Add(-1)
		if s.failCause != nil {
			return s.failCause
		}
		return errors.New("disk full: sensitive payload must not be forwarded")
	}
	s.mu.Lock()
	s.records = append(s.records, record)
	s.mu.Unlock()
	return nil
}
func (s *fixtureSink) Close() error { s.closed.Store(true); return nil }

func fixtureEvent(severity Severity, message string) Event {
	return Event{ID: EventLegacy, Severity: severity, Component: "fixture", Message: message}
}

func closeDispatcher(t *testing.T, d *Dispatcher) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultQueueExactEventBoundAndSeverityPreference(t *testing.T) {
	sink := &fixtureSink{started: make(chan struct{}), gate: make(chan struct{})}
	d, err := NewDispatcher(DispatcherOptions{}, SinkSpec{Name: "fixture", Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Emit(fixtureEvent(SevInfo, "in flight")); err != nil {
		t.Fatal(err)
	}
	<-sink.started
	start := time.Now()
	for i := range 1024 {
		if err := d.Emit(fixtureEvent(SevInfo, "queued")); err != nil {
			t.Fatal("default count cap smaller than 1024", i, err)
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatal("blocked sink stalled producers", elapsed)
	}
	if err := d.Emit(fixtureEvent(SevInfo, "overflow")); !errors.Is(err, ErrQueueFull) {
		t.Fatal("1025th queued event accepted", err)
	}
	if err := d.Emit(fixtureEvent(SevError, "important")); err != nil {
		t.Fatal("error did not displace lower priority event", err)
	}
	health := d.Snapshot().Sinks[0]
	if health.QueueEvents != 1024 || health.Dropped != 2 || health.QueueBytes > 4<<20 {
		t.Fatal("queue metrics wrong", health)
	}
	close(sink.gate)
	closeDispatcher(t, d)
	if d.Snapshot().Sinks[0].LossReported != 2 {
		t.Fatal("loss summary not delivered")
	}
	if err := d.Emit(fixtureEvent(SevInfo, "after close")); !errors.Is(err, ErrClosed) {
		t.Fatal("closed dispatcher accepted event")
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	found := false
	for _, record := range sink.records {
		found = found || record.Event.Message == "important"
	}
	if !found {
		t.Fatal("preferred error disappeared")
	}
}

func TestDefaultQueueExactByteBound(t *testing.T) {
	sink := &fixtureSink{started: make(chan struct{}), gate: make(chan struct{})}
	d, err := NewDispatcher(DispatcherOptions{}, SinkSpec{Name: "fixture", Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Emit(fixtureEvent(SevInfo, "in flight")); err != nil {
		t.Fatal(err)
	}
	<-sink.started
	event := fixtureEvent(SevInfo, strings.Repeat("a", MaxEventBytes))
	for i := range 64 {
		if err := d.Emit(event); err != nil {
			t.Fatal("4-MiB byte cap smaller than specified", i, err)
		}
	}
	if err := d.Emit(event); !errors.Is(err, ErrQueueFull) {
		t.Fatal("byte cap not enforced", err)
	}
	health := d.Snapshot().Sinks[0]
	if health.QueueEvents != 64 || health.QueueBytes != 4<<20 || health.Dropped != 1 {
		t.Fatal("incorrect exact byte accounting", health)
	}
	close(sink.gate)
	closeDispatcher(t, d)
}

func TestSlowSinkIsolationTimeoutAndBoundedDrain(t *testing.T) {
	slow := &fixtureSink{started: make(chan struct{}), gate: make(chan struct{})}
	fast := &fixtureSink{}
	emergency := make(chan Event, 16)
	d, err := NewDispatcher(DispatcherOptions{WriteTimeout: 20 * time.Millisecond, Emergency: func(e Event) { emergency <- e }},
		SinkSpec{Name: "slow", Sink: slow}, SinkSpec{Name: "fast", Local: true, Sink: fast})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Emit(fixtureEvent(SevInfo, "authentication continues")); err != nil {
		t.Fatal(err)
	}
	<-slow.started
	select {
	case event := <-emergency:
		if event.ErrorCode != "write_timeout" {
			t.Fatal(event)
		}
	case <-time.After(time.Second):
		t.Fatal("slow sink timeout invisible")
	}
	if d.Snapshot().Sinks[0].State != "degraded" {
		t.Fatal("slow sink health remained successful")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := d.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("uninterruptible sink exceeded shutdown budget silently", err)
	}
	fast.mu.Lock()
	written, diagnostic := 0, false
	for _, record := range fast.records {
		if record.Event.Message == "authentication continues" {
			written++
		}
		diagnostic = diagnostic || record.Event.ID == EventSink && record.Event.ErrorCode == "write_timeout"
	}
	fast.mu.Unlock()
	if written != 1 || !diagnostic {
		t.Fatal("slow sink blocked independent local sink")
	}
	close(slow.gate)
	closeDispatcher(t, d)
	if d.Snapshot().Sinks[0].Dropped != 1 {
		t.Fatal("late write incorrectly counted as successful")
	}
}

func TestWriteFailureRecoverySummaryAndSafeEmergency(t *testing.T) {
	sink := &fixtureSink{failCause: &os.PathError{Op: "write", Path: "sensitive filename must not be forwarded", Err: syscall.ENOSPC}}
	sink.fail.Store(1)
	emergency := make(chan Event, 16)
	d, err := NewDispatcher(DispatcherOptions{
		RetryMin: time.Millisecond, RetryMax: 2 * time.Millisecond,
		Emergency: func(e Event) { emergency <- e },
	}, SinkSpec{Name: "file", Local: true, Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := d.Emit(fixtureEvent(SevError, "safe diagnostic")); err != nil {
			t.Fatal(err)
		}
	}
	closeDispatcher(t, d)
	health := d.Snapshot().Sinks[0]
	if health.Failures != 1 || health.Dropped != 1 || health.LossReported != 1 || health.Written != 3 {
		t.Fatal("failed write/loss recovery accounting", health)
	}
	select {
	case event := <-emergency:
		if event.ErrorCode != "disk_full" || event.Message != "" {
			t.Fatal("raw sink error leaked", event)
		}
	case <-time.After(time.Second):
		t.Fatal("missing emergency channel diagnostic")
	}
}

func TestDispatcherValidationLocalChannelAndRejectedEvent(t *testing.T) {
	sink := &fixtureSink{}
	for _, opts := range []DispatcherOptions{
		{MaxQueueEvents: -1},
		{MaxQueueBytes: MaxEventBytes - 1},
		{RetryMax: 61 * time.Second},
		{WriteTimeout: 31 * time.Second},
		{RequireLocal: true},
	} {
		if _, err := NewDispatcher(opts, SinkSpec{Name: "remote", Sink: sink}); err == nil {
			t.Fatal("invalid dispatcher bounds/channel accepted", opts)
		}
	}
	d, err := NewDispatcher(DispatcherOptions{RequireLocal: true}, SinkSpec{Name: "file", Local: true, Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Emit(Event{}); err == nil || d.Snapshot().Rejected != 1 {
		t.Fatal("invalid input silently discarded", err)
	}
	closeDispatcher(t, d)
	// This was a shutdown-channel panic regression: invalid events can arrive
	// after workers have closed the emergency channel.
	if err := d.Emit(Event{}); err == nil {
		t.Fatal("invalid event after close accepted")
	}
}

func TestBlockedEmergencyIsBoundedAndNeverBlocksEmit(t *testing.T) {
	gate, started := make(chan struct{}), make(chan struct{})
	var once sync.Once
	sink := &fixtureSink{}
	d, err := NewDispatcher(DispatcherOptions{Emergency: func(Event) {
		once.Do(func() { close(started) })
		<-gate
	}}, SinkSpec{Name: "file", Local: true, Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Emit(Event{}); err == nil {
		t.Fatal("invalid event accepted")
	}
	<-started
	start := time.Now()
	for range 100 {
		if err := d.Emit(Event{}); err == nil {
			t.Fatal("invalid event accepted")
		}
	}
	health := d.Snapshot()
	if time.Since(start) > time.Second || health.EmergencyDropped != 84 || health.Rejected != 101 {
		t.Fatal("emergency channel is blocking/unbounded", health)
	}
	closeDispatcher(t, d)
	close(gate)
}

func TestCloseDrainsAcceptedEventsFromIdleWorker(t *testing.T) {
	for i := range 256 {
		sink := &fixtureSink{}
		d, err := NewDispatcher(DispatcherOptions{}, SinkSpec{Name: "file", Local: true, Sink: sink})
		if err != nil {
			t.Fatal(err)
		}
		runtime.Gosched()
		if err := d.Emit(fixtureEvent(SevInfo, "accepted before drain")); err != nil {
			t.Fatal(err)
		}
		closeDispatcher(t, d)
		if health := d.Snapshot().Sinks[0]; health.Written != 1 || health.Dropped != 0 || health.QueueEvents != 0 {
			t.Fatal("idle worker raced stop against accepted event", i, health)
		}
	}
}

func TestSinkErrorsUseSafeActionableCodes(t *testing.T) {
	for _, fixture := range []struct {
		err  error
		code string
	}{
		{syscall.ENOSPC, "disk_full"},
		{os.ErrPermission, "permission_denied"},
		{os.ErrClosed, "file_closed"},
		{context.DeadlineExceeded, "write_timeout"},
		{context.Canceled, "write_cancelled"},
		{errors.New("raw secret must not be logged"), "write_failed"},
	} {
		if code := sinkErrorCode(errors.Join(errors.New("wrapper"), fixture.err)); code != fixture.code {
			t.Fatal("safe sink error classification", code, fixture.code)
		}
	}
}

type panicCloseSink struct{}

func (*panicCloseSink) Write(context.Context, Record) error { return nil }
func (*panicCloseSink) Close() error                        { panic("synthetic close panic") }

func TestDispatcherZeroValueAndRecoverClosePanic(t *testing.T) {
	var zero Dispatcher
	if err := zero.Emit(fixtureEvent(SevInfo, "zero")); !errors.Is(err, ErrClosed) {
		t.Fatalf("zero Emit = %v, want ErrClosed", err)
	}
	if err := zero.SetGeneration(1); !errors.Is(err, ErrClosed) {
		t.Fatalf("zero SetGeneration = %v, want ErrClosed", err)
	}
	if err := zero.Close(t.Context()); err != nil {
		t.Fatalf("zero Close = %v", err)
	}

	d, err := NewDispatcher(DispatcherOptions{}, SinkSpec{Name: "panicclose", Local: true, Sink: &panicCloseSink{}})
	if err != nil {
		t.Fatal(err)
	}
	closeErr := d.Close(t.Context())
	if closeErr == nil || !strings.Contains(closeErr.Error(), "close panicked") {
		t.Fatalf("Close error = %v, want recovered close panic", closeErr)
	}
}
