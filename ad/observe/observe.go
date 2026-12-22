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
// Reason is a redacted, low-cardinality failure category when available.
type Event struct {
	Operation string
	Outcome   Outcome
	Reason    string
	Duration  time.Duration
}

// ExchangeEvent identifies routing endpoints, never query names, principals,
// filters, credentials or response payloads. Success means an exchange completed,
// not authentication success: a selected KDC error reply is still a response
// (and may populate Reason with the KRB5 error code).
// Address is the connected peer (possibly a proxy or a synthetic test address).
type ExchangeEvent struct {
	Protocol, Request          string
	Server, Address, Transport string
	Outcome                    Outcome
	Reason                     string
	Duration                   time.Duration
}

// SecurityContextEvent reports a completed GSSAPI or SSPI security context
// setup. It identifies the target SPN, TLS channel-binding usage, service
// ticket cache provenance, and negotiated enctype metadata, never key material,
// tickets, tokens, passwords, or user principals.
type SecurityContextEvent struct {
	TargetSPN         string
	TLSChannelBinding bool
	CacheHit          bool
	EnctypeID         int32
	Enctype           string
	Outcome           Outcome
	Reason            string
	Duration          time.Duration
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
	// SecurityContext opts into GSSAPI/SSPI security context completion events.
	SecurityContext func(context.Context, SecurityContextEvent)

	baseLogger *slog.Logger
	component  string
}

// Component returns the subsystem tag associated with hooks, or "" if untagged.
func (hooks Hooks) Component() string { return hooks.component }

// WithComponent returns a copy of hooks tagged with component. When Logger is
// non-nil, records are emitted with a single "component" attribute derived from
// the underlying logger so re-tagging does not duplicate the attribute.
func (hooks Hooks) WithComponent(component string) Hooks {
	if component == "" || hooks.component == component {
		return hooks
	}
	base := hooks.baseLogger
	if base == nil {
		base = hooks.Logger
	}
	hooks.component = component
	hooks.baseLogger = base
	if base != nil {
		hooks.Logger = base.With("component", component)
	}
	return hooks
}

// InheritLogger copies parent's underlying Logger when hooks has no Logger of
// its own, then tags hooks with component if hooks is not already tagged.
func (hooks Hooks) InheritLogger(parent Hooks, component string) Hooks {
	if hooks.Logger == nil && parent.Logger != nil {
		base := parent.baseLogger
		if base == nil {
			base = parent.Logger
		}
		hooks.baseLogger = base
		hooks.Logger = base
	}
	if hooks.component == "" && component != "" {
		hooks = hooks.WithComponent(component)
	}
	return hooks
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

func eventLevel(result Outcome) slog.Level {
	switch result {
	case Failed, Deadline:
		return slog.LevelWarn
	case Success, Canceled:
		return slog.LevelDebug
	default:
		return slog.LevelDebug
	}
}

// Completed reports a finished operation using a constant operation name.
// Callers must never use request data as the operation name.
func (hooks Hooks) Completed(ctx context.Context, operation string, started time.Time, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	event := Event{
		Operation: operation,
		Outcome:   outcome(err),
		Reason:    Reason(err),
		Duration:  time.Since(started),
	}
	if level := eventLevel(event.Outcome); hooks.Logger != nil && hooks.Logger.Enabled(ctx, level) {
		if event.Reason != "" {
			hooks.Logger.Log(ctx, level, "AD SDK operation completed",
				"operation", event.Operation, "outcome", string(event.Outcome),
				"reason", event.Reason, "duration", event.Duration)
		} else {
			hooks.Logger.Log(ctx, level, "AD SDK operation completed",
				"operation", event.Operation, "outcome", string(event.Outcome),
				"duration", event.Duration)
		}
	}
	if hooks.Observe != nil {
		hooks.Observe(ctx, event)
	}
}

// SecurityContextCompleted reports a finished GSSAPI/SSPI security context
// setup. It logs structured details to Logger (without emitting a duplicate
// generic operation log), invokes SecurityContext, and forwards a redacted
// Event to Observe for backward compatibility.
func (hooks Hooks) SecurityContextCompleted(ctx context.Context, event SecurityContextEvent, started time.Time, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	event.Outcome = outcome(err)
	event.Duration = time.Since(started)
	if event.Reason == "" {
		event.Reason = Reason(err)
	}
	if level := eventLevel(event.Outcome); hooks.Logger != nil && hooks.Logger.Enabled(ctx, level) {
		const maxSecurityContextLogArgs = 16
		args := make([]any, 0, maxSecurityContextLogArgs)
		args = append(args,
			"target_spn", event.TargetSPN,
			"tls_channel_binding", event.TLSChannelBinding,
			"cache_hit", event.CacheHit,
		)
		if event.Enctype != "" {
			args = append(args, "enctype", event.Enctype)
		}
		if event.EnctypeID != 0 {
			args = append(args, "enctype_id", event.EnctypeID)
		}
		args = append(args, "outcome", string(event.Outcome))
		if event.Reason != "" {
			args = append(args, "reason", event.Reason)
		}
		args = append(args, "duration", event.Duration)
		hooks.Logger.Log(ctx, level, "AD SDK security context completed", args...)
	}
	if hooks.SecurityContext != nil {
		hooks.SecurityContext(ctx, event)
	}
	if hooks.Observe != nil {
		hooks.Observe(ctx, Event{
			Operation: "security_context",
			Outcome:   event.Outcome,
			Reason:    event.Reason,
			Duration:  event.Duration,
		})
	}
}

// Exchanged reports an elected DNS/KDC response or a completed LDAP request.
// Protocol and Request must be constant protocol names, never request data.
func (hooks Hooks) Exchanged(ctx context.Context, event ExchangeEvent, started time.Time, err error) {
	event.Outcome, event.Duration = outcome(err), time.Since(started)
	if event.Reason == "" {
		event.Reason = Reason(err)
	}
	hooks.exchange(ctx, event)
}

func (hooks Hooks) exchange(ctx context.Context, event ExchangeEvent) {
	if ctx == nil {
		ctx = context.Background()
	}
	if level := eventLevel(event.Outcome); hooks.Logger != nil && hooks.Logger.Enabled(ctx, level) {
		if event.Reason != "" {
			hooks.Logger.Log(ctx, level, "AD SDK exchange completed",
				"protocol", event.Protocol, "request", event.Request, "server", event.Server,
				"address", event.Address, "transport", event.Transport,
				"outcome", string(event.Outcome), "reason", event.Reason, "duration", event.Duration)
		} else {
			hooks.Logger.Log(ctx, level, "AD SDK exchange completed",
				"protocol", event.Protocol, "request", event.Request, "server", event.Server,
				"address", event.Address, "transport", event.Transport,
				"outcome", string(event.Outcome), "duration", event.Duration)
		}
	}
	if hooks.Exchange != nil {
		hooks.Exchange(ctx, event)
	}
}

// WithExchanges forwards only exchange diagnostics to another borrowed hook.
// Existing operation callbacks and loggers remain independent. When hooks
// already has a Logger, parent.Logger is suppressed to avoid duplicate logs.
func (hooks Hooks) WithExchanges(parent Hooks) Hooks {
	if hooks.Logger != nil {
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
