package dns

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/observe"
)

// SummaryPurpose identifies which policy and attribution apply to DNS work.
type SummaryPurpose string

// Purposes supported by the DNS client.
const (
	PurposeApplication   SummaryPurpose = "application"
	PurposeDiscovery     SummaryPurpose = "discovery"
	PurposeBootstrap     SummaryPurpose = "bootstrap"
	PurposeQualification SummaryPurpose = "qualification"
	PurposeRecursion     SummaryPurpose = "recursion_probe"
	PurposeDiagnostic    SummaryPurpose = "diagnostic_recursion"
)

// WithPurpose selects host policies and observation attribution for DNS work.
// AD SDK phases set their own purposes. Unmarked operations use Application.
// Unknown purposes are rejected by DNS operations before network work.
// Purpose selects routing behavior, not namespace or authentication authority.
func WithPurpose(ctx context.Context, purpose SummaryPurpose) context.Context {
	return dnswire.WithPurpose(ctx, string(purpose))
}

// SummaryOutcome classifies completion without exposing raw errors.
type SummaryOutcome string

// Outcomes reported for a question or rejected lookup.
const (
	SummaryAnswered SummaryOutcome = "answered"
	SummaryNotFound SummaryOutcome = "not_found"
	SummaryNoData   SummaryOutcome = "no_data"
	SummaryFailed   SummaryOutcome = "failed"
	SummaryCanceled SummaryOutcome = "canceled"
	SummaryDeadline SummaryOutcome = "deadline"
)

// SummaryResponse is an elected response, not authentication or proof that a
// multi-question lookup/qualification succeeded. Server is the requested
// numeric endpoint; Address is the actual peer (possibly an injected proxy).
type SummaryResponse struct {
	Server    netip.AddrPort
	Address   string
	Transport string
	RCode     dnsmessage.RCode
}

// SummaryEvent is an opt-in, owned completion snapshot for one concrete
// question/race, or one rejected lookup admission with zero network attempts.
// Names/topology are sensitive; existing hooks remain name-free. No raw error,
// wire payload, credential or answer records are included.
//
// Duration spans question entry through selection and existing loser drain,
// including budget waits, attempts and fallback, but excludes this callback.
// It is not the whole LookupHost/LookupSRV/AD operation duration. LookupID groups
// child questions (A/AAAA and wire aliases); QuestionID is unique process-wide.
// IDs carry no identity and are not stable across processes.
//
// Winner is valid only for a single elected response. Consensus negatives have
// multiple Responses and no unique Winner. Responses is a private snapshot:
// consumers may retain it; mutating it cannot change owner state.
// ServersQueried counts distinct endpoints whose dials actually started.
// Attempts counts dial invocations, including failures and UDP/TCP fallback.
// Every count is final after all started losing workers have joined.
//
// Callbacks are instance-scoped, borrowed, synchronous and concurrency-safe
// consumer code. Return promptly; do not close/reenter the observing owner.
type SummaryEvent struct {
	// Scope identifies this question's trace or nearest observed parent. It is
	// zero without a tracing scope; LookupID/QuestionID keep their semantics.
	Scope                    observe.Scope
	LookupID, QuestionID     uint64
	Operation                string
	Purpose                  SummaryPurpose
	Name                     string
	Type                     dnsmessage.Type
	Duration                 time.Duration
	Outcome                  SummaryOutcome
	Winner                   SummaryResponse
	Responses                []SummaryResponse
	ServersQueried, Attempts int
}

func summaryOutcome(err error) SummaryOutcome {
	switch {
	case errors.Is(err, context.Canceled):
		return SummaryCanceled
	case errors.Is(err, context.DeadlineExceeded):
		return SummaryDeadline
	case errors.Is(err, ErrNotFound):
		return SummaryNotFound
	case errors.Is(err, ErrNoData):
		return SummaryNoData
	case err != nil:
		return SummaryFailed
	default:
		return SummaryAnswered
	}
}

func summaryPurpose(ctx context.Context) SummaryPurpose {
	if ctx != nil {
		if purpose := dnswire.Purpose(ctx); purpose != "" {
			return SummaryPurpose(purpose)
		}
	}
	return PurposeApplication
}

func (client *Client) summaryHook() func(context.Context, SummaryEvent) {
	if client.options.SummaryContext != nil {
		return client.options.SummaryContext
	}
	if client.options.Summary != nil {
		hook := client.options.Summary
		return func(_ context.Context, event SummaryEvent) { hook(event) }
	}
	return nil
}

func (client *Client) startLookup(ctx context.Context, name string, kind dnsmessage.Type, stage string) (dnsmessage.Question, *operation, error) {
	started := time.Now()
	query, err := question(name, kind)
	var current *operation
	if err == nil {
		current, err = client.begin(ctx)
	}
	hook := client.summaryHook()
	if err != nil {
		emitRejectedSummary(ctx, hook, query, name, kind, stage, started, err)
		return query, current, err
	}
	if current != nil {
		if hook != nil {
			current.lookupID, current.stage = dnswire.ObservationID(), stage
		}
		if trace, ok := dnswire.Trace(ctx); ok {
			current.lookupID = trace.LookupID
		}
	}
	return query, current, err
}

func emitRejectedSummary(
	ctx context.Context,
	hook func(context.Context, SummaryEvent),
	query dnsmessage.Question,
	name string,
	kind dnsmessage.Type,
	stage string,
	started time.Time,
	err error,
) {
	if hook == nil {
		return
	}
	if query.Name.Length != 0 {
		name = query.Name.String()
	}
	hookCtx := ctx
	if hookCtx == nil {
		hookCtx = context.Background()
	}
	hook(hookCtx, SummaryEvent{
		Scope: observe.ScopeFromContext(ctx), LookupID: dnswire.ObservationID(), QuestionID: dnswire.ObservationID(),
		Operation: stage, Purpose: summaryPurpose(ctx), Name: name, Type: kind,
		Duration: time.Since(started), Outcome: summaryOutcome(err),
	})
}

func summaryResponse(result outcome) SummaryResponse {
	return SummaryResponse{
		Server: result.endpoint.server, Address: result.peer.Address,
		Transport: result.peer.Transport, RCode: result.message.RCode,
	}
}
