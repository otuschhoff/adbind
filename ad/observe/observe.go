// Package observe provides optional instance-scoped SDK diagnostics.
// Hooks run synchronously, must return promptly, and must not close their owner.
// They never replace an operation's returned error. No default logger is used.
package observe

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

// Outcome is a fixed-cardinality operation result, not an error message.
type Outcome string

// Fixed outcomes for completed operations and exchanges.
const (
	Success  Outcome = "success"
	Canceled Outcome = "canceled"
	Deadline Outcome = "deadline"
	Failed   Outcome = "failed"
)

// Event intentionally excludes keys, queries, addresses and credential data.
type Event struct {
	Operation string
	Outcome   Outcome
	Duration  time.Duration
}

// ExchangeEvent identifies routing endpoints, never query names, principals,
// filters, credentials or response payloads. Success means an exchange completed,
// not authentication success: a selected KDC error reply is still a response.
// Address is the connected peer (possibly a proxy or a synthetic test address).
type ExchangeEvent struct {
	Protocol, Request          string
	Server, Address, Transport string
	Outcome                    Outcome
	Duration                   time.Duration
}

// Hooks belongs to one instance. The caller owns Logger and callbacks; neither
// is closed or globally installed. All callbacks must support concurrent work.
type Hooks struct {
	Logger   *slog.Logger
	Observe  func(context.Context, Event)
	Exchange func(context.Context, ExchangeEvent)
	// Trace opts into correlated operation/attempt timings and topology.
	// Borrowed callbacks must be prompt and concurrent-safe.
	Trace func(context.Context, TraceEvent)
}

func outcome(err error) Outcome {
	switch {
	case errors.Is(err, context.Canceled):
		return Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return Deadline
	case err != nil:
		return Failed
	default:
		return Success
	}
}

// Completed reports a finished operation using a constant operation name.
// Callers must never use request data as the operation name.
func (hooks Hooks) Completed(ctx context.Context, operation string, started time.Time, err error) {
	event := Event{Operation: operation, Outcome: outcome(err), Duration: time.Since(started)}
	if hooks.Logger != nil {
		hooks.Logger.DebugContext(ctx, "AD SDK operation completed",
			"operation", event.Operation, "outcome", string(event.Outcome), "duration", event.Duration)
	}
	if hooks.Observe != nil {
		hooks.Observe(ctx, event)
	}
}

// Exchanged reports an elected DNS/KDC response or a completed LDAP request.
// Protocol and Request must be constant protocol names, never request data.
func (hooks Hooks) Exchanged(ctx context.Context, event ExchangeEvent, started time.Time, err error) {
	event.Outcome, event.Duration = outcome(err), time.Since(started)
	hooks.exchange(ctx, event)
}

func (hooks Hooks) exchange(ctx context.Context, event ExchangeEvent) {
	if hooks.Logger != nil {
		hooks.Logger.DebugContext(ctx, "AD SDK exchange completed",
			"protocol", event.Protocol, "request", event.Request, "server", event.Server,
			"address", event.Address, "transport", event.Transport,
			"outcome", string(event.Outcome), "duration", event.Duration)
	}
	if hooks.Exchange != nil {
		hooks.Exchange(ctx, event)
	}
}

// WithExchanges forwards only exchange diagnostics to another borrowed hook.
// Existing operation callbacks and loggers remain independent.
func (hooks Hooks) WithExchanges(parent Hooks) Hooks {
	if parent.Logger == hooks.Logger {
		parent.Logger = nil
	}
	if parent.Exchange == nil && parent.Logger == nil {
		return hooks
	}
	local := hooks.Exchange
	hooks.Exchange = func(ctx context.Context, event ExchangeEvent) {
		if local != nil {
			local(ctx, event)
		}
		parent.exchange(ctx, event)
	}
	return hooks
}
