package windowsservice

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type testEngine struct {
	report Report
	done   chan error
	close  func(context.Context) error
}

func (e *testEngine) Snapshot() Report   { return e.report }
func (e *testEngine) Done() <-chan error { return e.done }
func (e *testEngine) Close(ctx context.Context) error {
	if e.close != nil {
		return e.close(ctx)
	}
	return nil
}

type testResource struct {
	mu     sync.Mutex
	closed bool
}

func (r *testResource) Close() error   { r.mu.Lock(); defer r.mu.Unlock(); r.closed = true; return nil }
func (r *testResource) isClosed() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.closed }

func TestReadinessDoesNotTrustReportedReadinessOrRawErrors(t *testing.T) {
	report := Report{Generation: 13, Listeners: listeners.Health{
		Readiness: "ready",
		Endpoints: []listeners.Snapshot{{
			Service: "dns", State: "retrying", Error: "never-export-raw-error",
			RetryCount: 3, NextRetry: time.Now().Add(time.Minute),
		}},
	}}
	status := makeStatus("adbind", "instance", "running", report)
	if status.Readiness != "unavailable" || status.Generation != 13 || status.Listeners[0].RetryCount != 3 {
		t.Fatal(status)
	}
	var encoded bytes.Buffer
	if err := writeFrame(&encoded, status); err != nil || bytes.Contains(encoded.Bytes(), []byte("never-export-raw-error")) {
		t.Fatal("raw diagnostic leaked", err)
	}
	report.Listeners.Endpoints[0].State = "bound"
	if makeStatus("adbind", "instance", "running", report).Readiness != "degraded" {
		t.Fatal("listener bind implied AD readiness")
	}
	report.DCs = []dcrouter.HealthSnapshot{{Role: dcrouter.DCRoleDNS, Status: dcrouter.HealthHealthy}}
	report.Logging.Sinks = []logging.SinkHealth{{Local: true, State: "healthy"}}
	if makeStatus("adbind", "instance", "running", report).Readiness != "ready" ||
		makeStatus("adbind", "instance", "stopping", report).Readiness != "unavailable" {
		t.Fatal("health and process state were conflated")
	}
	report.Logging.Sinks[0].State = "degraded"
	if makeStatus("adbind", "instance", "running", report).Readiness != "degraded" {
		t.Fatal("failed logging was ready")
	}
}

func TestLifecycleCancellationFailureAndBoundedDrain(t *testing.T) {
	for _, scenario := range []string{"stop", "engine-failure", "drain-timeout", "start-timeout"} {
		t.Run(scenario, func(t *testing.T) {
			resource := &testResource{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			engine := &testEngine{done: make(chan error, 1)}
			entered := make(chan struct{})
			if scenario == "drain-timeout" {
				engine.close = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
			}
			if scenario == "engine-failure" {
				engine.done <- errors.New("synthetic engine failure")
			}
			err := run(ctx, Options{ShutdownTimeout: 20 * time.Millisecond, StartTimeout: 20 * time.Millisecond},
				func(ctx context.Context) (Engine, error) {
					if scenario == "start-timeout" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return engine, nil
				}, func(_ *runtimeOwner) (io.Closer, error) { close(entered); return resource, nil },
				func(phase string) {
					if phase == "running" && scenario != "engine-failure" {
						cancel()
					}
				})
			<-entered
			if scenario == "stop" && (err != nil || !resource.isClosed()) {
				t.Fatal("graceful stop failed", err)
			}
			if scenario != "stop" && err == nil {
				t.Fatal("failure reported successful")
			}
			if scenario == "drain-timeout" && resource.isClosed() {
				t.Fatal("unfinished drain released duplicate-instance protection")
			}
			if scenario == "start-timeout" {
				deadline := time.Now().Add(time.Second)
				for !resource.isClosed() && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if !resource.isClosed() {
					t.Fatal("late startup did not release owner")
				}
			}
		})
	}
}

func TestControlAuthorizationFramingAndVersions(t *testing.T) {
	for _, fixture := range []struct {
		request Request
		peer    subject
		code    string
		stop    bool
	}{
		{Request{1, "status"}, subject{reader: true}, "", false},
		{Request{1, "stop"}, subject{reader: true}, "access_denied", false},
		{Request{1, "status"}, subject{}, "access_denied", false},
		{Request{2, "stop"}, subject{admin: true}, "unsupported_schema", false},
		{Request{1, "reload"}, subject{admin: true}, "unsupported_operation", false},
		{Request{1, "stop"}, subject{admin: true}, "", true},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		r := &runtimeOwner{opts: Options{Name: "adbind"}, phase: "running", cancel: cancel}
		server, client := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- r.handle(server, func(net.Conn) (subject, error) { return fixture.peer, nil })
			if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		}()
		if err := writeFrame(client, fixture.request); err != nil {
			t.Fatal(err)
		}
		var response Response
		if err := readFrame(client, &response); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil || response.ErrorCode != fixture.code || response.OK != (fixture.code == "") ||
			(ctx.Err() != nil) != fixture.stop {
			t.Fatal(response, err)
		}
		if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
		cancel()
	}
	for _, body := range []string{
		`{"schema_version":1,"operation":"status","unexpected":1}`,
		`{"schema_version":1,"operation":"status","operation":"stop"}`, `{} {}`, `[]`,
	} {
		var data bytes.Buffer
		var prefix [4]byte
		size := len(body)
		if size > MaxControlBytes {
			t.Fatalf("control fixture body exceeds frame limit: %d", size)
			return
		}
		binary.BigEndian.PutUint32(prefix[:], uint32(size))
		data.Write(prefix[:])
		data.WriteString(body)
		if err := readFrame(&data, new(Request)); err == nil {
			t.Fatal("invalid request accepted", body)
		}
	}

	for _, size := range []uint32{0, MaxControlBytes + 1} {
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], size)
		if err := readFrame(bytes.NewReader(prefix[:]), new(Request)); err == nil {
			t.Fatal("bad frame admitted")
		}
	}
}

func TestLateInitializationAndNonCooperativeDrainRetainOwnership(t *testing.T) {
	for _, lateStart := range []bool{false, true} {
		resource := &testResource{}
		release := make(chan struct{})
		engine := &testEngine{done: make(chan error)}
		if !lateStart {
			engine.close = func(context.Context) error { <-release; return nil }
		}
		ctx, cancel := context.WithCancel(context.Background())
		start := time.Now()
		err := run(ctx, Options{StartTimeout: 20 * time.Millisecond, ShutdownTimeout: 20 * time.Millisecond},
			func(context.Context) (Engine, error) {
				if lateStart {
					<-release
				}
				return engine, nil
			}, func(*runtimeOwner) (io.Closer, error) { return resource, nil },
			func(phase string) {
				if phase == "running" {
					cancel()
				}
			})
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second || resource.isClosed() {
			t.Fatal("uncooperative work exceeded budget or released ownership", err)
		}
		close(release)
		deadline := time.Now().Add(time.Second)
		for !resource.isClosed() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if !resource.isClosed() {
			t.Fatal("completed late work did not release ownership")
		}
	}
}

type runtimeTestRelease func() error

func (release runtimeTestRelease) Close() error { return release() }

func TestRuntimeCanceledStartupClosesLateEngineBeforePlatformRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		returnEngine := make(chan struct{})
		finishClose := make(chan struct{})
		returned := make(chan error, 1)
		var events []string
		record := func(event string) { events = append(events, event) }
		go func() {
			returned <- run(ctx, Options{StartTimeout: time.Second, ShutdownTimeout: time.Second},
				func(context.Context) (Engine, error) {
					record("factory entered")
					<-returnEngine
					return &testEngine{close: func(drain context.Context) error {
						record("engine closing")
						if drain.Err() != nil {
							t.Error("late engine received canceled drain context")
						}
						<-finishClose
						record("engine closed")
						return nil
					}}, nil
				}, func(*runtimeOwner) (io.Closer, error) {
					record("platform acquired")
					return runtimeTestRelease(func() error { record("platform released"); return nil }), nil
				}, record)
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-returned:
			if !errors.Is(err, context.Canceled) {
				t.Error("startup did not preserve cancellation:", err)
			}
		default:
			t.Error("startup did not return while the factory was blocked")
		}
		want := []string{"starting", "platform acquired", "factory entered"}
		if !slices.Equal(events, want) {
			t.Errorf("before late result: %v, want %v", events, want)
		}
		close(returnEngine)
		synctest.Wait()
		want = append(want, "engine closing")
		if !slices.Equal(events, want) {
			t.Errorf("during late drain: %v, want %v", events, want)
		}
		close(finishClose)
		synctest.Wait()
		want = append(want, "engine closed", "platform released")
		if !slices.Equal(events, want) {
			t.Errorf("after late drain: %v, want %v", events, want)
		}
	})
}

func TestStatusAndResponseShapesAreBoundedAndExplicit(t *testing.T) {
	report := Report{DCs: make([]dcrouter.HealthSnapshot, 192)}
	status := makeStatus("adbind", "instance", "running", report)
	if len(status.DCs) != 64 || status.DCsOmitted != 128 {
		t.Fatal("DC health truncation was silent", status)
	}
	if err := writeFrame(io.Discard, status); err != nil {
		t.Fatal(err)
	}
	for _, response := range []Response{
		{SchemaVersion: 1, OK: true},
		{SchemaVersion: 1, OK: false},
		{SchemaVersion: 2, OK: true},
		{SchemaVersion: 1, OK: true, Status: &Status{SchemaVersion: 1, Name: "adbind", ProcessID: 2}},
	} {
		if err := validateResponse(Request{1, "status"}, response, "adbind", 1); err == nil {
			t.Fatal("invalid success-shaped status response accepted", response)
		}
	}
}
