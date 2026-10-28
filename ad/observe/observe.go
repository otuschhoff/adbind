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

// Hooks belongs to one instance. The caller owns Logger and Observe; neither
// is closed or globally installed. Observe must support concurrent operations.
type Hooks struct {
	Logger  *slog.Logger
	Observe func(context.Context, Event)
}

// Completed reports a finished operation using a constant operation name.
// Callers must never use request data as the operation name.
func (hooks Hooks) Completed(ctx context.Context, operation string, started time.Time, err error) {
	outcome := Success
	switch {
	case errors.Is(err, context.Canceled):
		outcome = Canceled
	case errors.Is(err, context.DeadlineExceeded):
		outcome = Deadline
	case err != nil:
		outcome = Failed
	}
	event := Event{Operation: operation, Outcome: outcome, Duration: time.Since(started)}
	if hooks.Logger != nil {
		hooks.Logger.DebugContext(ctx, "AD SDK operation completed",
			"operation", event.Operation, "outcome", string(event.Outcome), "duration", event.Duration)
	}
	if hooks.Observe != nil {
		hooks.Observe(ctx, event)
	}
}
