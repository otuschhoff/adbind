package addns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns/internal/topology"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/observe"
)

// DiagnosticOptions enables payload-free failure receipts and the explicit
// Diagnose API, never automatic probes. RecursionProbeZone is required when
// Enabled. Timeout defaults to 500ms (maximum 2s); MinInterval defaults to 5s
// (minimum 1s). At most one diagnostic runs per owner, to one failed endpoint,
// with at most two dials (UDP and optional TCP fallback), without retries.
// Observe is borrowed, synchronous, concurrent-safe consumer code; do not
// close/reenter the owner. It runs once per Diagnose call, including skips.
type DiagnosticOptions struct {
	Enabled              bool
	Timeout, MinInterval time.Duration
	Observe              func(DiagnosticResult)
}

// FailureKind classifies lookup and probe failures without exposing payloads.
type FailureKind string

// Failure kinds shared by lookup receipts and diagnostic reports.
const (
	FailureUnknown      FailureKind = "failed"
	FailureRefused      FailureKind = "refused"
	FailureSERVFAIL     FailureKind = "servfail"
	FailureTimeout      FailureKind = "timeout"
	FailureTransport    FailureKind = "transport"
	FailureMalformed    FailureKind = "malformed"
	FailureUnusable     FailureKind = "unusable_response"
	FailureNotFound     FailureKind = "not_found"
	FailureNoData       FailureKind = "no_data"
	FailureCanceled     FailureKind = "canceled"
	FailureCapacity     FailureKind = "capacity"
	FailureInvalid      FailureKind = "invalid"
	FailurePolicy       FailureKind = "policy"
	FailureClosed       FailureKind = "closed"
	FailureTopology     FailureKind = "topology_changed"
	FailureInconsistent FailureKind = "inconsistent"
)

// FailureEndpoint contains only evidence from an actually attempted external
// question that failed. HasResponse distinguishes RCodeSuccess from no reply.
type FailureEndpoint struct {
	QuestionID         uint64
	Server             netip.AddrPort
	Address, Transport string
	Kind               FailureKind
	RCode              dnsmessage.RCode
	HasResponse        bool
}

// ResolutionFailure describes a whole failed core lookup, not a failed child
// of a successful lookup. Endpoints contains at most one external failure per
// selected endpoint, in plan order, without names, answers or raw errors.
type ResolutionFailure struct {
	LookupID  uint64
	Kind      FailureKind
	Endpoints []FailureEndpoint
}

// ResolutionError wraps the original lookup error unchanged. errors.Is/As and
// Error retain the original behavior. It exists only when diagnostics are
// enabled and a lookup reached the qualified data owner.
type ResolutionError struct {
	cause    error
	evidence *lookupEvidence
	used     atomic.Bool
}

func (failure *ResolutionError) Error() string {
	if failure == nil || failure.cause == nil {
		return "invalid DNS resolution failure receipt"
	}
	return failure.cause.Error()
}

func (failure *ResolutionError) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.cause
}

// Details returns an owned snapshot; it is not permission to probe an arbitrary
// server. Diagnose accepts only a receipt minted by the same client.
func (failure *ResolutionError) Details() ResolutionFailure {
	if failure == nil || failure.evidence == nil {
		return ResolutionFailure{Kind: FailureInvalid}
	}
	result := failure.evidence.details(classifyFailure(failure.cause))
	if result.Kind == FailureUnknown && len(result.Endpoints) > 0 {
		kind := result.Endpoints[0].Kind
		if !slices.ContainsFunc(result.Endpoints, func(endpoint FailureEndpoint) bool { return endpoint.Kind != kind }) {
			result.Kind = kind
		}
	}
	return result
}

// DiagnosticSkipReason explains why a probe was skipped or its endpoint retired.
type DiagnosticSkipReason string

// Diagnostic skip reasons describe admission and endpoint lifecycle decisions.
const (
	DiagnosticNotSkipped     DiagnosticSkipReason = ""
	DiagnosticDisabled       DiagnosticSkipReason = "disabled"
	DiagnosticNoFailure      DiagnosticSkipReason = "no_failure"
	DiagnosticNoEvidence     DiagnosticSkipReason = "no_evidence"
	DiagnosticForeignFailure DiagnosticSkipReason = "foreign_failure"
	DiagnosticNegativeAnswer DiagnosticSkipReason = "negative_answer"
	DiagnosticNotRelevant    DiagnosticSkipReason = "no_relevant_external_failure"
	DiagnosticLocalFailure   DiagnosticSkipReason = "local_failure"
	DiagnosticPolicy         DiagnosticSkipReason = "namespace_policy"
	DiagnosticCanceled       DiagnosticSkipReason = "canceled"
	DiagnosticDeadline       DiagnosticSkipReason = "deadline"
	DiagnosticInvalidContext DiagnosticSkipReason = "invalid_context"
	DiagnosticClosed         DiagnosticSkipReason = "closed"
	DiagnosticCapacity       DiagnosticSkipReason = "capacity"
	DiagnosticRetired        DiagnosticSkipReason = "retired"
	DiagnosticAlreadyUsed    DiagnosticSkipReason = "already_used"
	DiagnosticThrottled      DiagnosticSkipReason = "throttled"
)

// DiagnosticOutcome classifies the supplementary probe, not the original lookup.
type DiagnosticOutcome string

// Diagnostic outcomes distinguish DNS answers from probe failures.
const (
	DiagnosticAnswered        DiagnosticOutcome = "probe_answered"
	DiagnosticNotFound        DiagnosticOutcome = "probe_not_found"
	DiagnosticNoData          DiagnosticOutcome = "probe_no_data"
	DiagnosticFailed          DiagnosticOutcome = "probe_failed"
	DiagnosticCanceledOutcome DiagnosticOutcome = "probe_canceled"
	DiagnosticDeadlineOutcome DiagnosticOutcome = "probe_deadline"
)

// DiagnosticResult is supplementary evidence, never a resolution result or
// causal explanation. Ran means a network dial started. Duration spans this
// Diagnose call through cleanup, excluding Observe. LookupID and
// Original.QuestionID correlate the failure; QuestionID identifies this probe
// and its DNS summary. Probe names appear only in the opt-in DNS summary.
// Duration may be zero for completed wire work below clock resolution.
type DiagnosticResult struct {
	LookupID, QuestionID     uint64
	Failure                  FailureKind
	Original                 FailureEndpoint
	Ran                      bool
	Skip                     DiagnosticSkipReason
	Outcome                  DiagnosticOutcome
	ProbeFailure             FailureKind
	Duration                 time.Duration
	Server                   netip.AddrPort
	Address, Transport       string
	RCode                    dnsmessage.RCode
	HasResponse              bool
	ServersQueried, Attempts int
}

type lookupEvidence struct {
	owner    *Client
	caller   context.Context
	id       uint64
	deadline time.Time
	plan     topology.Plan
	mu       sync.Mutex
	failures map[netip.AddrPort]FailureEndpoint
}

func newLookupEvidence(client *Client, current *operation, plan topology.Plan) *lookupEvidence {
	deadline, _ := current.ctx.Deadline()
	return &lookupEvidence{
		owner: client, caller: current.caller, id: dnswire.ObservationID(), deadline: deadline,
		plan: plan, failures: make(map[netip.AddrPort]FailureEndpoint),
	}
}

func (evidence *lookupEvidence) record(event dnswire.FailureEvidence) {
	evidence.mu.Lock()
	defer evidence.mu.Unlock()
	if _, exists := evidence.failures[event.Server]; exists {
		return
	}
	evidence.failures[event.Server] = FailureEndpoint{
		QuestionID: event.QuestionID,
		Server:     event.Server, Address: event.Address, Transport: event.Transport,
		Kind: FailureKind(event.Kind), RCode: event.RCode, HasResponse: event.HasResponse,
	}
}

func (evidence *lookupEvidence) details(kind FailureKind) ResolutionFailure {
	evidence.mu.Lock()
	defer evidence.mu.Unlock()
	result := ResolutionFailure{
		LookupID:  evidence.id,
		Kind:      kind,
		Endpoints: make([]FailureEndpoint, 0, len(evidence.failures)),
	}
	for _, server := range evidence.plan.Servers {
		if failure, exists := evidence.failures[server.Address]; exists {
			result.Endpoints = append(result.Endpoints, failure)
		}
	}
	return result
}

func (client *Client) lookupError(current *operation, err error) error {
	if current.evidence == nil {
		return err
	}
	return &ResolutionError{cause: err, evidence: current.evidence}
}

func classifyFailure(err error) FailureKind {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return FailureCanceled
	case errors.Is(err, context.DeadlineExceeded):
		return FailureTimeout
	case errors.Is(err, ErrClosed):
		return FailureClosed
	case errors.Is(err, ErrCapacity):
		return FailureCapacity
	case errors.Is(err, ErrInvalidOptions):
		return FailureInvalid
	case errors.Is(err, ErrNamespaceScope):
		return FailurePolicy
	case errors.Is(err, ErrTopologyChanged):
		return FailureTopology
	case errors.Is(err, ErrMalformed):
		return FailureMalformed
	case errors.Is(err, ErrInconsistent):
		return FailureInconsistent
	case errors.Is(err, ErrNotFound):
		return FailureNotFound
	case errors.Is(err, ErrNoData):
		return FailureNoData
	}
	if network, ok := errors.AsType[net.Error](err); ok {
		if network.Timeout() {
			return FailureTimeout
		}
		return FailureTransport
	}
	return FailureUnknown
}

func validateDiagnostics(options *Options) error {
	settings := &options.Diagnostics
	if !settings.Enabled {
		if settings.Timeout != 0 || settings.MinInterval != 0 {
			return fmt.Errorf("%w: diagnostic limits require explicit enablement", ErrInvalidOptions)
		}
		return nil
	}
	const (
		defaultDiagnosticTimeout     = 500 * time.Millisecond
		defaultDiagnosticMinInterval = 5 * time.Second
		minDiagnosticTimeout         = time.Millisecond
		maxDiagnosticTimeout         = 2 * time.Second
		minDiagnosticInterval        = time.Second
		maxDiagnosticInterval        = time.Hour
	)
	if settings.Timeout == 0 {
		settings.Timeout = defaultDiagnosticTimeout
	}
	if settings.MinInterval == 0 {
		settings.MinInterval = defaultDiagnosticMinInterval
	}
	if settings.Timeout < minDiagnosticTimeout || settings.Timeout > maxDiagnosticTimeout ||
		settings.MinInterval < minDiagnosticInterval || settings.MinInterval > maxDiagnosticInterval {
		return fmt.Errorf("%w: diagnostic timeout/interval outside supported bounds", ErrInvalidOptions)
	}
	return nil
}

// Diagnose explicitly investigates an eligible failed lookup from this owner.
// Call only after checking the whole Query/LookupHost/LookupSRV error, using the
// same caller context. A fresh context cannot extend the failed lookup's saved
// deadline. No automatic probe is issued by any lookup, refresh or constructor.
//
// Only actual external question failures (REFUSED/SERVFAIL, unusable/malformed
// replies, attempt timeout or transport failure) are eligible. Successful
// questions, valid negatives, internal-only work, local/final validation errors,
// capacity/policy/closure/cancellation and retired endpoints do not justify a
// probe. Terminal validation failures without eligible wire evidence skip.
// One receipt is single-use; owner-wide concurrency and cooldown bounds are
// stronger than a per-endpoint coalescing limit. Busy/cooling calls skip.
//
// It probes one still-qualified failed endpoint without changing routing,
// health, refresh state or answers, and never retries the original question.
// Return the original lookup error to the application, not this result.
func (client *Client) Diagnose(ctx context.Context, lookupErr error) DiagnosticResult {
	started := time.Now()
	result := DiagnosticResult{Failure: classifyFailure(lookupErr)}
	if client == nil {
		result.Skip = DiagnosticClosed
		return result
	}
	finished := false
	if hook := client.options.Diagnostics.Observe; hook != nil {
		defer func() {
			if !finished {
				result.Duration = time.Since(started)
			}
			hook(result)
		}()
	}
	client.diagnose(ctx, lookupErr, &result)
	result.Duration = time.Since(started)
	finished = true
	return result
}

func (client *Client) diagnosticReceipt(ctx context.Context, lookupErr error, result *DiagnosticResult) (*ResolutionError, DiagnosticSkipReason) {
	if !client.options.Diagnostics.Enabled {
		return nil, DiagnosticDisabled
	}
	if lookupErr == nil {
		return nil, DiagnosticNoFailure
	}
	failure, _ := errors.AsType[*ResolutionError](lookupErr)
	if failure != nil && failure.evidence != nil {
		result.LookupID = failure.evidence.id
		result.Failure = failure.Details().Kind
	}
	if ctx == nil {
		return nil, DiagnosticInvalidContext
	}
	if err := ctx.Err(); err != nil {
		return nil, diagnosticContextSkip(err)
	}
	client.mu.Lock()
	closed := client.closed
	client.mu.Unlock()
	if closed {
		return nil, DiagnosticClosed
	}
	if client.options.QualificationPolicy == QualificationNamespaceOnly {
		return nil, DiagnosticPolicy
	}
	if skip := diagnosticFailureSkip(result.Failure); skip != DiagnosticNotSkipped {
		return nil, skip
	}
	if failure == nil || failure.evidence == nil || failure.cause == nil {
		return nil, DiagnosticNoEvidence
	}
	return failure, DiagnosticNotSkipped
}

func diagnosticFailureSkip(kind FailureKind) DiagnosticSkipReason {
	switch kind {
	case FailureNotFound, FailureNoData:
		return DiagnosticNegativeAnswer
	case FailureCanceled:
		return DiagnosticCanceled
	case FailureClosed, FailureCapacity, FailureInvalid, FailurePolicy, FailureTopology, FailureInconsistent:
		return DiagnosticLocalFailure
	case FailureUnknown, FailureRefused, FailureSERVFAIL, FailureTimeout, FailureTransport, FailureMalformed, FailureUnusable:
		return DiagnosticNotSkipped
	}
	return DiagnosticNotSkipped
}

func diagnosticContextSkip(err error) DiagnosticSkipReason {
	if errors.Is(err, context.Canceled) {
		return DiagnosticCanceled
	}
	return DiagnosticDeadline
}

func eligibleDiagnosticEndpoint(endpoint FailureEndpoint) bool {
	switch endpoint.Kind {
	case FailureRefused, FailureSERVFAIL, FailureTimeout, FailureTransport, FailureMalformed, FailureUnusable:
		return true
	case FailureUnknown, FailureNotFound, FailureNoData, FailureCanceled, FailureCapacity,
		FailureInvalid, FailurePolicy, FailureClosed, FailureTopology, FailureInconsistent:
		return false
	}
	return false
}

func (client *Client) diagnose(ctx context.Context, lookupErr error, result *DiagnosticResult) {
	failure, skip := client.diagnosticReceipt(ctx, lookupErr, result)
	if failure == nil {
		result.Skip = skip
		return
	}
	evidence := failure.evidence
	if evidence.owner != client {
		result.Skip = DiagnosticForeignFailure
		return
	}
	if err := evidence.caller.Err(); err != nil {
		result.Skip = diagnosticContextSkip(err)
		return
	}
	result.LookupID = evidence.id
	if !time.Now().Before(evidence.deadline) {
		result.Skip = DiagnosticDeadline
		return
	}
	details := failure.Details()
	index := slices.IndexFunc(details.Endpoints, eligibleDiagnosticEndpoint)
	if index < 0 {
		result.Skip = DiagnosticNotRelevant
		return
	}
	result.Original = details.Endpoints[index]
	plan := diagnosticPlan(evidence.plan, result.Original.Server)
	if err := client.topology.Validate(plan); err != nil {
		result.Skip = DiagnosticRetired
		return
	}
	if !failure.used.CompareAndSwap(false, true) {
		result.Skip = DiagnosticAlreadyUsed
		return
	}
	client.runDiagnostic(ctx, result, evidence, plan)
}

func diagnosticPlan(original topology.Plan, address netip.AddrPort) topology.Plan {
	plan := topology.Plan{Generation: original.Generation}
	for _, server := range original.Servers {
		if server.Address == address {
			plan.Servers = []topology.Server{server}
			break
		}
	}
	return plan
}

func (client *Client) runDiagnostic(ctx context.Context, result *DiagnosticResult, evidence *lookupEvidence, plan topology.Plan) {
	current, err := client.begin(ctx, false)
	if err != nil {
		switch {
		case errors.Is(err, ErrClosed):
			result.Skip = DiagnosticClosed
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			result.Skip = diagnosticContextSkip(err)
		default:
			result.Skip = DiagnosticCapacity
		}
		return
	}
	defer client.finish(current)
	client.mu.Lock()
	if client.diagnosticRunning || time.Now().Before(client.nextDiagnostic) {
		client.mu.Unlock()
		result.Skip = DiagnosticThrottled
		return
	}
	client.diagnosticRunning = true
	client.nextDiagnostic = time.Now().Add(client.options.Diagnostics.MinInterval)
	client.mu.Unlock()
	defer func() {
		client.mu.Lock()
		client.diagnosticRunning = false
		client.mu.Unlock()
	}()
	deadline := time.Now().Add(client.options.Diagnostics.Timeout)
	if evidence.deadline.Before(deadline) {
		deadline = evidence.deadline
	}
	work, cancel := context.WithDeadline(current.ctx, deadline)
	defer cancel()
	stopOriginal := context.AfterFunc(evidence.caller, cancel)
	defer stopOriginal()
	release, err := client.budget.Acquire(dnswire.WithBudget(work, client.budget))
	if err != nil {
		result.Skip = diagnosticContextSkip(err)
		return
	}
	defer release()
	if err := client.topology.Validate(plan); err != nil {
		result.Skip = DiagnosticRetired
		return
	}
	*result = client.probeDiagnostic(work, *result, plan)
}

func (client *Client) buildDiagnosticQuestion() (dnsmessage.Question, FailureKind, error) {
	label, err := dnswire.RandomLabel()
	if err != nil {
		return dnsmessage.Question{}, FailureUnknown, fmt.Errorf("generate diagnostic label: %w", err)
	}
	kind := dnsmessage.TypeA
	if client.options.DNS.HostPolicies.Diagnostic.Preference == dns.PreferIPv6 {
		kind = dnsmessage.TypeAAAA
	}
	query, err := dnswire.Question(label+"."+client.options.RecursionProbeZone, kind)
	if err != nil {
		return dnsmessage.Question{}, FailureInvalid, fmt.Errorf("build diagnostic question: %w", err)
	}
	return query, "", nil
}

func (client *Client) probeDiagnostic(ctx context.Context, result DiagnosticResult, plan topology.Plan) DiagnosticResult {
	ctx = dns.WithPurpose(ctx, dns.PurposeDiagnostic)
	var observedErr error
	ctx, observed := client.options.DNS.Hooks.StartOperation(ctx, "dns_diagnostic_recursion")
	defer func() { observed(observedErr) }()
	ctx = dnswire.WithHooks(ctx, client.options.DNS.Hooks)
	started := time.Now()
	if err := dnswire.ContextError(ctx); err != nil {
		observedErr = err
		result.Skip = diagnosticContextSkip(err)
		return result
	}
	query, failureClass, err := client.buildDiagnosticQuestion()
	if err != nil {
		observedErr = err
		result.Outcome, result.ProbeFailure, result.Skip = DiagnosticFailed, failureClass, DiagnosticLocalFailure
		return result
	}
	counts := &dnswire.AttemptCounts{}
	work := dnswire.WithAttemptCounts(ctx, counts)
	result.QuestionID, result.Server = dnswire.ObservationID(), result.Original.Server
	messageBytes, records := client.options.DNS.MaxMessageBytes, client.options.DNS.MaxRecords
	if messageBytes == 0 {
		messageBytes = dns.DefaultMaxMessageBytes
	}
	if records == 0 {
		records = dns.DefaultMaxRecords
	}
	message, peer, wireErr := dnswire.ExchangeWithPeer(work, result.Server.String(), query,
		dnswire.Dial(client.options.DNS.DialContext),
		dnswire.Limits{MessageBytes: messageBytes, Records: records})
	result.ServersQueried, result.Attempts = counts.Snapshot()
	result.Ran = result.Attempts > 0
	result.Address, result.Transport = peer.Address, peer.Transport
	probeErr := wireErr
	if message != nil {
		result.HasResponse, result.RCode = true, message.RCode
	}
	if probeErr == nil {
		probeErr = topology.RecursionEvidence(message, strings.TrimSuffix(query.Name.String(), "."), query.Type)
	}
	observedErr = probeErr
	summaryOutcome := classifyDiagnosticProbe(&result, query, message, wireErr, probeErr)
	if err := client.topology.Validate(plan); err != nil {
		result.Skip = DiagnosticRetired
	}
	client.emitDiagnosticObservations(ctx, result, plan, query, message, wireErr, probeErr, summaryOutcome, started)
	return result
}

func (client *Client) emitDiagnosticObservations(
	ctx context.Context,
	result DiagnosticResult,
	plan topology.Plan,
	query dnsmessage.Question,
	message *dnsmessage.Message,
	wireErr, probeErr error,
	summaryOutcome dns.SummaryOutcome,
	started time.Time,
) {
	if hook := client.options.DNS.Observe; hook != nil {
		hook(dns.Event{
			Stage: "diagnostic_attempt", Kind: query.Type, Server: result.Server,
			Generation: plan.Generation, Duration: time.Since(started), Err: probeErr,
		})
	}
	if wireErr == nil {
		client.options.DNS.Hooks.Exchanged(ctx, observe.ExchangeEvent{
			Protocol: "dns", Request: "diagnostic_recursion",
			Server: result.Server.String(), Address: result.Address, Transport: result.Transport,
		}, started, nil)
	}
	if hook := client.options.DNS.Summary; hook != nil {
		event := dns.SummaryEvent{
			Scope: observe.ScopeFromContext(ctx), LookupID: result.LookupID, QuestionID: result.QuestionID, Operation: "diagnose",
			Purpose: dns.PurposeDiagnostic, Name: query.Name.String(), Type: query.Type, Outcome: summaryOutcome,
			Duration: time.Since(started), ServersQueried: result.ServersQueried, Attempts: result.Attempts,
		}
		if message != nil {
			event.Winner = dns.SummaryResponse{Server: result.Server, Address: result.Address, Transport: result.Transport, RCode: message.RCode}
			event.Responses = []dns.SummaryResponse{event.Winner}
		}
		hook(event)
	}
}

func classifyDiagnosticProbe(result *DiagnosticResult, query dnsmessage.Question, message *dnsmessage.Message, wireErr, probeErr error) dns.SummaryOutcome {
	result.Outcome = DiagnosticFailed
	result.ProbeFailure = classifyFailure(probeErr)
	if result.ProbeFailure == FailureUnknown {
		result.ProbeFailure = FailureUnusable
		if wireErr != nil {
			result.ProbeFailure = FailureTransport
		}
	}
	switch {
	case errors.Is(probeErr, context.Canceled):
		result.Outcome = DiagnosticCanceledOutcome
		return dns.SummaryCanceled
	case errors.Is(probeErr, context.DeadlineExceeded):
		result.Outcome = DiagnosticDeadlineOutcome
		return dns.SummaryDeadline
	case probeErr == nil && message != nil:
		result.ProbeFailure = ""
		return classifyDiagnosticAnswer(result, query, message)
	case message != nil && message.RCode == dnsmessage.RCodeRefused:
		result.ProbeFailure = FailureRefused
	case message != nil && message.RCode == dnsmessage.RCodeServerFailure:
		result.ProbeFailure = FailureSERVFAIL
	}
	return dns.SummaryFailed
}

func classifyDiagnosticAnswer(result *DiagnosticResult, query dnsmessage.Question, message *dnsmessage.Message) dns.SummaryOutcome {
	if message.RCode == dnsmessage.RCodeNameError {
		result.Outcome = DiagnosticNotFound
		return dns.SummaryNotFound
	}
	answers, _ := dnswire.Answers(message, query.Name.String(), query.Type)
	if len(answers) == 0 {
		result.Outcome = DiagnosticNoData
		return dns.SummaryNoData
	}
	result.Outcome = DiagnosticAnswered
	return dns.SummaryAnswered
}
