package observe

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// ScopeID is process-local, carries no identity and is not stable across runs.
type ScopeID uint64

// Scope identifies one operation or attempt and its immediate observed parent.
// Shared producers belong to their initiating caller, not every joined waiter.
type Scope struct {
	ID, ParentID ScopeID
}

// TraceKind distinguishes operations from individual connection and exchange attempts.
type TraceKind string

// Trace kinds describe the work being measured.
const (
	OperationTrace   TraceKind = "operation"
	OSOperationTrace TraceKind = "os_managed_operation"
	ConnectionTrace  TraceKind = "connection_attempt"
	ExchangeTrace    TraceKind = "exchange_attempt"
)

// TracePhase identifies the start or completion of a scope.
type TracePhase string

// Each observed scope has one event for each phase.
const (
	TraceStarted   TracePhase = "started"
	TraceCompleted TracePhase = "completed"
)

// TraceEvent is an opt-in payload-free observation. Operation names are SDK
// constants. Endpoint fields disclose topology, but never names of DNS questions,
// LDAP filters, principals, credentials, security tokens or message content.
//
// Exactly one started/completed pair is emitted per observed scope. Attempts
// start immediately before actual dial/request work, not candidate scheduling.
// Connection and exchange attempts are distinct; never add them together.
// Elected ExchangeEvent and DNS SummaryEvent are not additional attempts.
//
// Duration spans Start through completion, excluding this scope's callbacks.
// Parent durations include nested work and sibling durations may overlap.
// Response means a complete transport reply was received, not authentication,
// query success, usable records, protection validation or race election.
// Average only completed exchange events with Response for response latency;
// keep failed/canceled durations and connection durations separate.
type TraceEvent struct {
	Scope
	Kind                      TraceKind
	Phase                     TracePhase
	Operation                 string
	Protocol, Server, Address string
	Transport                 string
	Outcome                   Outcome
	Reason                    string
	Duration                  time.Duration
	Response                  bool
}

type scopeKey struct{}

var scopeID atomic.Uint64 //nolint:gochecknoglobals // Scope IDs must be unique across SDK instances in the process.

// ScopeFromContext returns the current trace scope, or the zero scope if absent.
func ScopeFromContext(ctx context.Context) Scope {
	if ctx == nil {
		return Scope{}
	}
	scope, _ := ctx.Value(scopeKey{}).(Scope)
	return scope
}

// WithScope transfers only correlation, never cancellation or other request
// values. It is useful for owner-managed shared producers with private budgets.
func WithScope(ctx context.Context, scope Scope) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, scopeKey{}, scope)
}

func noopAttemptFinish(string, bool, error) {}
func noopOperationFinish(error)             {}

func (hooks Hooks) start(ctx context.Context, event TraceEvent) (context.Context, func(string, bool, error)) {
	if hooks.Trace == nil || ctx == nil {
		return ctx, noopAttemptFinish
	}
	event.Scope = Scope{ID: ScopeID(scopeID.Add(1)), ParentID: ScopeFromContext(ctx).ID}
	event.Phase = TraceStarted
	work := WithScope(ctx, event.Scope)
	hooks.Trace(work, event)
	started := time.Now()
	return work, func(address string, response bool, err error) {
		event.Phase, event.Duration = TraceCompleted, time.Since(started)
		event.Address, event.Response = address, response
		event.Outcome = traceOutcome(ctx, err)
		if event.Outcome != Canceled {
			event.Reason = Reason(err)
		}
		hooks.Trace(work, event)
	}
}

func traceOutcome(ctx context.Context, err error) Outcome {
	if err == nil {
		return Success
	}
	if cause := ctx.Err(); cause != nil {
		return outcome(cause)
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return Deadline
	}
	return outcome(err)
}

// StartOperation scopes timing and nested work; finish must be called once.
// It adds no workers, deadlines, cancellation, routing or network work.
func (hooks Hooks) StartOperation(ctx context.Context, operation string) (context.Context, func(error)) {
	if hooks.Trace == nil || ctx == nil {
		return ctx, noopOperationFinish
	}
	work, finish := hooks.start(ctx, TraceEvent{Kind: OperationTrace, Operation: operation})
	return work, func(err error) { finish("", false, err) }
}

// StartOSOperation measures an SDK call into an OS-managed service. Its duration
// is observable, but internal endpoints, retries and wire timings are not.
func (hooks Hooks) StartOSOperation(ctx context.Context, operation string) (context.Context, func(error)) {
	if hooks.Trace == nil || ctx == nil {
		return ctx, noopOperationFinish
	}
	work, finish := hooks.start(ctx, TraceEvent{Kind: OSOperationTrace, Operation: operation})
	return work, func(err error) { finish("", false, err) }
}

// StartAttempt scopes one actual connection or request attempt. event.Request
// identifies a constant operation kind. finish must be called exactly once.
// It accepts the observed peer, complete-reply flag and local result.
func (hooks Hooks) StartAttempt(ctx context.Context, kind TraceKind, event ExchangeEvent) (context.Context, func(string, bool, error)) {
	return hooks.start(ctx, TraceEvent{
		Kind: kind, Operation: event.Request,
		Protocol: event.Protocol, Server: event.Server, Transport: event.Transport,
	})
}

// WithDiagnostics preserves WithExchanges behavior and forwards opt-in Trace
// and SecurityContext events exactly once to each configured parent/leaf
// callback. Existing Observe callbacks are not forwarded or replaced.
func (hooks Hooks) WithDiagnostics(parent Hooks) Hooks {
	hooks = hooks.WithExchanges(parent)
	if parent.Trace != nil {
		local := hooks.Trace
		hooks.Trace = func(ctx context.Context, event TraceEvent) {
			if local != nil {
				local(ctx, event)
			}
			parent.Trace(ctx, event)
		}
	}
	if parent.SecurityContext != nil {
		local := hooks.SecurityContext
		hooks.SecurityContext = func(ctx context.Context, event SecurityContextEvent) {
			if local != nil {
				local(ctx, event)
			}
			parent.SecurityContext(ctx, event)
		}
	}
	return hooks
}
