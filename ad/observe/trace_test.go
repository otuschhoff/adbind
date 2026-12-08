package observe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sync"
	"testing"
)

func TestPublicTraceInventory(t *testing.T) {
	for _, contract := range []struct {
		value  any
		fields []string
	}{
		{Hooks{}, []string{"Logger", "Observe", "Exchange", "Trace", "SecurityContext", "baseLogger", "component"}},
		{Scope{}, []string{"ID", "ParentID"}},
		{TraceEvent{}, []string{"Scope", "Kind", "Phase", "Operation", "Protocol", "Server", "Address", "Transport", "Outcome", "Reason", "Duration", "Response"}},
	} {
		declared := reflect.TypeOf(contract.value)
		if declared.NumField() != len(contract.fields) {
			t.Fatal("public observation field inventory changed", declared)
		}
		for i, field := range contract.fields {
			if declared.Field(i).Name != field {
				t.Fatal(declared, field)
			}
		}
	}
}

func TestTraceScopesConcurrentNestingAndForwarding(t *testing.T) {
	var mu sync.Mutex
	var parent, leaf []TraceEvent
	parentHooks := Hooks{Trace: func(_ context.Context, event TraceEvent) {
		mu.Lock()
		defer mu.Unlock()
		parent = append(parent, event)
	}}
	leafHooks := Hooks{Trace: func(ctx context.Context, event TraceEvent) {
		if ScopeFromContext(ctx) != event.Scope {
			t.Error("callback context does not identify its scope")
		}
		mu.Lock()
		defer mu.Unlock()
		leaf = append(leaf, event)
	}}.WithDiagnostics(parentHooks)
	ctx, finish := leafHooks.StartOperation(t.Context(), "outer")
	outer := ScopeFromContext(ctx)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			child, done := leafHooks.StartOperation(ctx, "nested")
			attempt, completed := leafHooks.StartAttempt(child, ExchangeTrace,
				ExchangeEvent{Protocol: "kerberos", Request: "TGS-REQ", Server: "dc.example.test:88", Transport: "tcp"})
			if ScopeFromContext(attempt).ParentID != ScopeFromContext(child).ID {
				t.Error("attempt lost nesting")
			}
			completed("192.0.2.1:88", true, nil)
			done(nil)
		})
	}
	workers.Wait()
	finish(nil)
	if len(parent) != 34 || len(leaf) != len(parent) {
		t.Fatal("duplicate or lost forwarding", len(parent), len(leaf))
	}
	starts := make(map[ScopeID]TraceEvent)
	ends := make(map[ScopeID]TraceEvent)
	for _, event := range parent {
		if event.ID == 0 || event.Duration < 0 {
			t.Fatal(event)
		}
		switch event.Phase {
		case TraceStarted:
			if _, duplicate := starts[event.ID]; duplicate {
				t.Fatal("duplicate start", event)
			}
			starts[event.ID] = event
		case TraceCompleted:
			if _, duplicate := ends[event.ID]; duplicate {
				t.Fatal("duplicate completion", event)
			}
			ends[event.ID] = event
		default:
			t.Fatal(event)
		}
	}
	for id, event := range starts {
		end, exists := ends[id]
		if !exists || end.Outcome != Success || end.ParentID != event.ParentID || end.Kind != event.Kind {
			t.Fatal("unpaired scope", event, end)
		}
		if event.Operation == "nested" && event.ParentID != outer.ID {
			t.Fatal("concurrent caller lost parent", event)
		}
		if event.ParentID != 0 && ends[event.ParentID].Duration < end.Duration {
			t.Fatal("nested time escaped parent boundary", event, end)
		}
	}
}

func TestTraceOutcomesAndOSVisibility(t *testing.T) {
	for _, test := range []struct {
		err  error
		want Outcome
	}{{nil, Success}, {errors.New("private message"), Failed}, {context.Canceled, Canceled}, {context.DeadlineExceeded, Deadline}} {
		var event TraceEvent
		hooks := Hooks{Trace: func(_ context.Context, value TraceEvent) { event = value }}
		_, finish := hooks.StartOSOperation(t.Context(), "service_ticket")
		finish(test.err)
		if event.Kind != OSOperationTrace || event.Outcome != test.want || event.Response || event.Server != "" ||
			event.Address != "" || event.Transport != "" || event.Phase != TraceCompleted {
			t.Fatal("OS wire visibility was fabricated", event)
		}
	}
	ctx, finish := (Hooks{}).StartOperation(t.Context(), "disabled")
	finish(nil)
	if ctx != t.Context() || ScopeFromContext(ctx).ID != 0 {
		t.Fatal("disabled hooks changed context")
	}
}

func TestTraceCompletionOutcomePrecedence(t *testing.T) {
	timeout := fmt.Errorf("read failed: %w", os.ErrDeadlineExceeded)
	for _, test := range []struct {
		name   string
		cancel bool
		err    error
		want   Outcome
	}{
		{name: "wrapped socket timeout", err: timeout, want: Deadline},
		{name: "context cancellation overrides timeout", cancel: true, err: timeout, want: Canceled},
		{name: "successful completion survives cancellation", cancel: true, want: Success},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var completed TraceEvent
			hooks := Hooks{Trace: func(_ context.Context, event TraceEvent) {
				if event.Phase == TraceCompleted {
					completed = event
				}
			}}
			_, finish := hooks.StartOperation(ctx, "test_operation")
			if test.cancel {
				cancel()
			}
			finish(test.err)
			if completed.Outcome != test.want {
				t.Fatalf("completion outcome = %q, want %q", completed.Outcome, test.want)
			}
		})
	}
}
