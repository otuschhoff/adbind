package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	transportconn "github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/observe"
)

const (
	maxTimeout           = 30 * time.Second
	maxAttemptTimeout    = 10 * time.Second
	maxOperations        = 1024
	maxAttempts          = 128
	maxConcurrentServers = 32
	maxServers           = 128
	maxAliases           = 16
	maxRecords           = 8192
	maxAddresses         = 4096
	initialBackoff       = time.Second
	maxBackoff           = 30 * time.Second
)

type endpoint struct {
	server            netip.AddrPort
	failures          uint32
	next              time.Time
	started, finished uint64
	identity          uint64
}

type operation struct {
	ctx          context.Context
	cancel       context.CancelFunc
	plan         []*endpoint
	used         map[*endpoint]struct{}
	meta         Metadata
	lookupID     uint64
	stage        string
	hostPolicy   HostPolicy
	hostKind     dnsmessage.Type
	hostAnswers  map[netip.AddrPort]bool
	hostFailures map[*endpoint]uint64
}

type Client struct {
	mu              sync.Mutex
	options         Options
	endpoints       map[netip.AddrPort]*endpoint
	order           []*endpoint
	generation      uint64
	active          map[*operation]struct{}
	closed          bool
	drained         chan struct{}
	budget          *dnswire.Budget
	now             func() time.Time
	owned           map[dnswire.ServerIdentity]*endpoint
	ownedGeneration uint64
}

func normalizeOptions(options Options) (Options, error) {
	if err := options.HostPolicies.Validate(); err != nil {
		return Options{}, err
	}
	if err := dnswire.ValidateClientLimits(options.MaxOperations, options.MaxAttempts, options.ConcurrentServers,
		options.MaxServers, options.MaxAliases, options.MaxRecords, options.MaxAddresses, options.MaxMessageBytes,
		options.Timeout, options.AttemptTimeout); err != nil {
		return Options{}, err
	}
	for _, limit := range []struct {
		value         *int
		fallback, max int
	}{
		{&options.MaxOperations, DefaultMaxOperations, maxOperations},
		{&options.MaxAttempts, DefaultMaxAttempts, maxAttempts},
		{&options.ConcurrentServers, DefaultConcurrentServers, maxConcurrentServers},
		{&options.MaxServers, DefaultMaxServers, maxServers},
		{&options.MaxAliases, DefaultMaxAliases, maxAliases},
		{&options.MaxRecords, DefaultMaxRecords, maxRecords},
		{&options.MaxAddresses, DefaultMaxAddresses, maxAddresses},
		{&options.MaxMessageBytes, DefaultMaxMessageBytes, DefaultMaxMessageBytes},
	} {
		if *limit.value == 0 {
			*limit.value = limit.fallback
		}
		if *limit.value < 1 || *limit.value > limit.max {
			return Options{}, fmt.Errorf("%w: numeric limit outside supported bounds", ErrInvalidOptions)
		}
	}
	if options.MaxMessageBytes < 12 {
		return Options{}, fmt.Errorf("%w: message limit smaller than DNS header", ErrInvalidOptions)
	}
	if options.Timeout == 0 {
		options.Timeout = DefaultTimeout
	}
	if options.AttemptTimeout == 0 {
		options.AttemptTimeout = DefaultAttemptTimeout
	}
	if options.Timeout < 0 || options.Timeout > maxTimeout || options.AttemptTimeout < 0 || options.AttemptTimeout > maxAttemptTimeout {
		return Options{}, fmt.Errorf("%w: timeout outside supported bounds", ErrInvalidOptions)
	}
	return options, nil
}

func validateServers(input []netip.AddrPort, limit int) ([]netip.AddrPort, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("%w: explicit servers required", ErrInvalidOptions)
	}
	if len(input) > limit {
		return nil, ErrCapacity
	}
	result := make([]netip.AddrPort, 0, len(input))
	for _, server := range input {
		server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
		if !server.IsValid() || server.Port() == 0 || server.Addr().IsUnspecified() || server.Addr().IsMulticast() {
			return nil, fmt.Errorf("%w: invalid numeric server endpoint", ErrInvalidOptions)
		}
		if !slices.Contains(result, server) {
			result = append(result, server)
		}
	}
	return result, nil
}

func New(options Options) (*Client, error) {
	options, err := normalizeOptions(options)
	if err != nil {
		return nil, err
	}
	servers, err := validateServers(options.Servers, options.MaxServers)
	if err != nil {
		return nil, err
	}
	options.Servers = nil
	client := &Client{
		options: options, generation: 1, endpoints: make(map[netip.AddrPort]*endpoint),
		active: make(map[*operation]struct{}), drained: make(chan struct{}),
		budget: dnswire.NewBudget(options.MaxAttempts), now: time.Now,
	}
	for _, server := range servers {
		current := &endpoint{server: server}
		client.endpoints[server] = current
		client.order = append(client.order, current)
	}
	return client, nil
}

func (client *Client) SetServers(input []netip.AddrPort) error {
	servers, err := validateServers(input, client.options.MaxServers)
	if err != nil {
		return err
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return ErrClosed
	}
	next := make(map[netip.AddrPort]*endpoint, len(servers))
	order := make([]*endpoint, 0, len(servers))
	for _, server := range servers {
		current := client.endpoints[server]
		if current == nil {
			current = &endpoint{server: server}
		}
		next[server] = current
		order = append(order, current)
	}
	if !slices.Equal(order, client.order) {
		client.generation++
	}
	client.endpoints, client.order = next, order
	return nil
}

func (client *Client) Snapshot() Snapshot {
	client.mu.Lock()
	defer client.mu.Unlock()
	result := Snapshot{
		Generation: client.generation, Closed: client.closed,
		ActiveOperations: len(client.active), ActiveAttempts: client.budget.Active(),
	}
	for _, current := range client.order {
		result.Servers = append(result.Servers, EndpointState{current.server, current.failures, current.next})
	}
	return result
}

func (client *Client) begin(ctx context.Context) (*operation, error) {
	if err := contextFailure(ctx); err != nil {
		return nil, err
	}
	policy, err := client.options.HostPolicies.ForPurpose(summaryPurpose(ctx))
	if err != nil {
		return nil, err
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return nil, ErrClosed
	}
	if len(client.active) >= client.options.MaxOperations {
		return nil, ErrCapacity
	}
	work, cancel := context.WithTimeout(ctx, client.options.Timeout)
	current := &operation{
		ctx: work, cancel: cancel, plan: slices.Clone(client.order),
		used: make(map[*endpoint]struct{}), meta: Metadata{Generation: client.generation}, hostPolicy: policy,
	}
	if policy, ok := dnswire.Policy(ctx); ok {
		current.plan = nil
		if policy.InventoryGeneration >= client.ownedGeneration {
			retained := make(map[dnswire.ServerIdentity]*endpoint, len(policy.Inventory))
			for _, identity := range policy.Inventory {
				target := client.owned[identity]
				if target == nil {
					target = &endpoint{server: identity.Address, identity: identity.Token}
				}
				retained[identity] = target
			}
			client.owned, client.ownedGeneration = retained, policy.InventoryGeneration
		}
		for _, wanted := range policy.Servers {
			if client.owned[wanted] == nil {
				cancel()
				return nil, ErrTopologyChanged
			}
		}
		for _, wanted := range policy.Servers {
			target := client.endpoints[wanted.Address]
			fresh := client.owned[wanted]
			if target != fresh {
				client.endpoints[wanted.Address] = fresh
				for index, existing := range client.order {
					if existing == target {
						client.order[index] = fresh
					}
				}
			}
			current.plan = append(current.plan, fresh)
		}
		current.meta.Generation = policy.Generation
	}
	slices.SortStableFunc(current.plan, func(left, right *endpoint) int {
		if left.failures < right.failures {
			return -1
		}
		if left.failures > right.failures {
			return 1
		}
		return 0
	})
	client.active[current] = struct{}{}
	return current, nil
}

func (client *Client) finish(current *operation, stage string, kind dnsmessage.Type, started time.Time, err error) {
	current.cancel()
	client.mu.Lock()
	delete(client.active, current)
	if client.closed && len(client.active) == 0 {
		select {
		case <-client.drained:
		default:
			close(client.drained)
		}
	}
	client.mu.Unlock()
	client.observe(Event{Stage: stage, Kind: kind, Generation: current.meta.Generation, Duration: time.Since(started), Err: err})
}

func (client *Client) observe(event Event) {
	if client.options.Observe != nil {
		client.options.Observe(event)
	}
}

func (client *Client) publish(current *operation) error {
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return errors.Join(ErrClosed, current.ctx.Err())
	}
	if err := contextFailure(current.ctx); err != nil {
		return err
	}
	policy, owned := dnswire.Policy(current.ctx)
	for used := range current.used {
		if !owned && client.endpoints[used.server] != used {
			return ErrTopologyChanged
		}
	}
	if owned {
		contributors := make([]netip.AddrPort, 0, len(current.used))
		for used := range current.used {
			contributors = append(contributors, used.server)
		}
		if policy.Contributors != nil {
			policy.Contributors(contributors)
		}
		if len(contributors) > 0 {
			return policy.Check(contributors)
		}
	}
	return nil
}

// Close stops admission even with an expired context. A later call may finish
// draining a nonconforming borrowed transport; drained clients return nil.
func (client *Client) Close(ctx context.Context) error {
	client.mu.Lock()
	client.closed = true
	for current := range client.active {
		current.cancel()
	}
	if len(client.active) == 0 {
		select {
		case <-client.drained:
		default:
			close(client.drained)
		}
	}
	done := client.drained
	client.mu.Unlock()
	select {
	case <-done:
		return nil
	default:
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		select {
		case <-done:
			return nil
		default:
		}
		return errors.Join(ErrCleanupIncomplete, ctx.Err())
	}
}

func question(name string, kind dnsmessage.Type) (dnsmessage.Question, error) {
	return dnswire.Question(name, kind)
}

type outcome struct {
	endpoint *endpoint
	message  *dnsmessage.Message
	err      error
	peer     transportconn.Peer
	started  time.Time
}

// Provisional observations must not make an unavailable/inconsistent operation
// match an absence sentinel through errors.Is.
type negativeEvidence struct{ status error }

func contextFailure(ctx context.Context) error {
	return dnswire.ContextError(ctx)
}

func (evidence negativeEvidence) Error() string {
	return "provisional " + evidence.status.Error()
}

func familyConflict(causes ...error) error {
	result := []error{ErrInconsistent}
	for _, cause := range causes {
		if cause != nil {
			result = append(result, negativeEvidence{cause})
		}
	}
	return errors.Join(result...)
}

func (client *Client) complete(current *operation, err error) error {
	if guard := client.publish(current); guard != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoData) {
			return guard
		}
		return errors.Join(guard, err)
	}
	return err
}

func (client *Client) attempt(ctx context.Context, current *operation, target *endpoint, query dnsmessage.Question) outcome {
	result := outcome{endpoint: target}
	release, err := dnswire.AttemptBudget(ctx, client.budget).Acquire(ctx)
	if err != nil {
		result.err = err
		return result
	}
	defer release()
	client.mu.Lock()
	policy, owned := dnswire.Policy(ctx)
	retryFamily := query.Type != current.hostKind && current.hostFailures[target] != 0 &&
		current.hostFailures[target] == target.finished
	if !owned && client.endpoints[target.server] != target {
		result.err = ErrTopologyChanged
	} else if target.next.After(client.now()) && !retryFamily {
		result.err = fmt.Errorf("%w: endpoint in backoff", ErrUnavailable)
	}
	if result.err == nil && owned {
		result.err = policy.Check([]netip.AddrPort{target.server})
	}
	if result.err != nil {
		client.mu.Unlock()
		return result
	}
	target.started++
	token := target.started
	client.mu.Unlock()
	started := time.Now()
	result.started = started
	attempt, cancel := context.WithTimeout(ctx, client.options.AttemptTimeout)
	result.message, result.peer, result.err = dnswire.ExchangeWithPeer(dnswire.WithHooks(attempt, client.options.Hooks), target.server.String(), query, dnswire.Dial(client.options.DialContext),
		dnswire.Limits{MessageBytes: client.options.MaxMessageBytes, Records: client.options.MaxRecords})
	cancel()
	if result.err == nil {
		result.message.AuthenticData = false
		if owned && !policy.Recursive(result.message, query) {
			result.err = fmt.Errorf("%w: unusable recursive response", ErrUnavailable)
		} else {
			result.err = responseOutcome(ctx, result.message, query, client.options.MaxAliases)
		}
	}
	if trace, ok := dnswire.Trace(ctx); ok && result.err != nil &&
		!errors.Is(result.err, ErrNotFound) && !errors.Is(result.err, ErrNoData) &&
		!errors.Is(result.err, context.Canceled) && externalQuestion(policy, result.message, query, client.options.MaxAliases) {
		event := dnswire.FailureEvidence{
			QuestionID: trace.QuestionID, Server: target.server,
			Address: result.peer.Address, Transport: result.peer.Transport, Kind: failureKind(result.err, result.message),
		}
		if result.message != nil {
			event.RCode, event.HasResponse = result.message.RCode, true
		}
		trace.Record(event)
	}
	client.mu.Lock()
	eligible := !owned || policy.Check([]netip.AddrPort{target.server}) == nil
	currentTarget := client.endpoints[target.server] == target
	if owned {
		currentTarget = client.owned[dnswire.ServerIdentity{Address: target.server, Token: target.identity}] == target
	}
	if currentTarget && token >= target.finished && contextFailure(ctx) == nil &&
		eligible && !errors.Is(result.err, context.Canceled) && !errors.Is(result.err, ErrCapacity) &&
		!errors.Is(result.err, ErrTopologyChanged) && !errors.Is(result.err, dnswire.ErrNamespaceScope) {
		target.finished = token
		if result.err == nil || errors.Is(result.err, ErrNoData) || errors.Is(result.err, ErrNotFound) {
			target.failures, target.next = 0, time.Time{}
		} else if !retryFamily && (query.Type == current.hostKind || !current.hostAnswers[target.server]) {
			// A resolver serving this lookup's validated addresses must remain
			// usable even if its other address family is broken.
			target.failures = min(target.failures+1, 16)
			delay := min(maxBackoff, initialBackoff<<min(target.failures-1, 5))
			target.next = client.now().Add(delay)
			if query.Type == current.hostKind && current.hostFailures != nil {
				// This lookup may still try the other family after its own failure.
				// A newer completion must retain authority over backoff.
				current.hostFailures[target] = token
			}
		}
	}
	client.mu.Unlock()
	if owned && eligible && policy.Failed != nil && result.err != nil &&
		contextFailure(ctx) == nil && !errors.Is(result.err, ErrNotFound) && !errors.Is(result.err, ErrNoData) &&
		!errors.Is(result.err, context.Canceled) && !errors.Is(result.err, ErrCapacity) && !errors.Is(result.err, ErrTopologyChanged) {
		if !errors.Is(result.err, dnswire.ErrNamespaceScope) {
			policy.Failed(target.server, result.err)
		}
	}
	client.observe(Event{Stage: "attempt", Kind: query.Type, Server: target.server, Generation: current.meta.Generation, Duration: time.Since(started), Err: result.err})
	return result
}

func responseOutcome(ctx context.Context, message *dnsmessage.Message, query dnsmessage.Question, aliasLimit int) error {
	if message == nil {
		return ErrMalformed
	}
	if policy, owned := dnswire.Policy(ctx); owned && policy.NamespaceOnly {
		if err := namespaceAliases(policy, message, query, aliasLimit); err != nil {
			return err
		}
	}
	if message.RCode != dnsmessage.RCodeSuccess && message.RCode != dnsmessage.RCodeNameError {
		return fmt.Errorf("%w: response code %d", ErrUnavailable, message.RCode)
	}
	records, alias, err := answerData(message, query)
	if err != nil {
		return err
	}
	if message.RCode == dnsmessage.RCodeSuccess && (len(records) > 0 || alias != "") {
		return nil
	}
	if message.RCode == dnsmessage.RCodeNameError && len(records) > 0 {
		return ErrInconsistent
	}
	proofName := query.Name.String()
	if message.RCode == dnsmessage.RCodeNameError && alias != "" {
		seen := map[string]bool{proofName: true}
		for alias != "" {
			if len(seen) > aliasLimit {
				return ErrCapacity
			}
			if seen[alias] {
				return ErrInconsistent
			}
			seen[alias] = true
			proofName = alias
			target, err := question(alias, query.Type)
			if err != nil {
				return malformedName(err)
			}
			records, alias, err = answerData(message, target)
			if err != nil {
				return err
			}
			if len(records) != 0 {
				return ErrInconsistent
			}
		}
	}
	if policy, owned := dnswire.Policy(ctx); owned {
		proof, err := question(proofName, query.Type)
		if err != nil {
			return malformedName(err)
		}
		if !policy.Recursive(message, proof) {
			return fmt.Errorf("%w: terminal negative proof lacks recursive capability", ErrUnavailable)
		}
	}
	if message.Authoritative || message.RecursionAvailable {
		name := strings.ToLower(proofName)
		for _, resource := range message.Authorities {
			if resource.Header.Class != dnsmessage.ClassINET || resource.Header.Type != dnsmessage.TypeSOA {
				continue
			}
			zone := strings.ToLower(resource.Header.Name.String())
			if zone == "." || name == zone || strings.HasSuffix(name, "."+zone) {
				if message.RCode == dnsmessage.RCodeNameError {
					return ErrNotFound
				}
				return ErrNoData
			}
		}
	}
	return fmt.Errorf("%w: incomplete negative proof", ErrMalformed)
}

func (client *Client) query(current *operation, query dnsmessage.Question) (response *dnsmessage.Message, resultErr error) {
	work := current.ctx
	work, observed := client.options.Hooks.StartOperation(work, "dns_question")
	defer func() { observed(resultErr) }()
	retention := time.Duration(1<<63 - 1)
	if cache := dnswire.QuestionCacheFrom(work); cache != nil {
		if policy, owned := dnswire.Policy(work); owned {
			cached := cache.BeginQuestion(work, policy.Generation, query)
			if message, ok := cached.Get(); ok {
				if message == nil {
					return nil, fmt.Errorf("%w: empty cached response", ErrMalformed)
				}
				if err := policy.CheckQuestion(query); err != nil {
					return nil, err
				}
				for _, endpoint := range current.plan {
					current.used[endpoint] = struct{}{}
				}
				return message, responseOutcome(work, message, query, client.options.MaxAliases)
			}
			started := cache.Now()
			defer func() {
				if (resultErr == nil || errors.Is(resultErr, ErrNotFound) || errors.Is(resultErr, ErrNoData)) &&
					dnswire.ContextError(work) == nil {
					cached.Put(response, started, retention)
				} else {
					cached.Failed()
				}
			}()
		}
	}
	var summary SummaryEvent
	questionID := uint64(0)
	if trace, ok := dnswire.Trace(work); ok {
		questionID = dnswire.ObservationID()
		failures := &questionFailures{}
		parent := trace.Record
		trace.QuestionID, trace.Record = questionID, failures.record
		work = dnswire.WithFailureTrace(work, trace)
		defer func() {
			if resultErr != nil && !errors.Is(resultErr, ErrNotFound) && !errors.Is(resultErr, ErrNoData) {
				for _, event := range failures.events {
					parent(event)
				}
			}
		}()
	}
	if hook := client.options.Summary; hook != nil {
		started := time.Now()
		counts := &dnswire.AttemptCounts{}
		work = dnswire.WithAttemptCounts(work, counts)
		if questionID == 0 {
			questionID = dnswire.ObservationID()
		}
		summary = SummaryEvent{
			Scope: observe.ScopeFromContext(work), LookupID: current.lookupID, QuestionID: questionID,
			Operation: current.stage, Purpose: summaryPurpose(work), Name: query.Name.String(), Type: query.Type,
		}
		defer func() {
			summary.ServersQueried, summary.Attempts = counts.Snapshot()
			summary.Duration, summary.Outcome = time.Since(started), summaryOutcome(resultErr)
			hook(summary)
		}()
	}
	if policy, owned := dnswire.Policy(work); owned {
		if err := policy.CheckQuestion(query); err != nil {
			return nil, err
		}
	}
	var failures []error
	var negatives []outcome
	var negative error
	conflicting := false
	var message *dnsmessage.Message
	err := dnswire.Race(work, current.plan, client.options.ConcurrentServers, nil,
		func(ctx context.Context, target *endpoint) outcome {
			return client.attempt(ctx, current, target, query)
		}, func(result outcome) bool {
			if result.err == nil {
				current.used[result.endpoint] = struct{}{}
				current.meta.Answers = append(current.meta.Answers, Answer{result.endpoint.server, query.Type, current.meta.Generation})
				message = result.message
				if client.options.Summary != nil {
					summary.Winner = summaryResponse(result)
					summary.Responses = []SummaryResponse{summary.Winner}
				}
				client.options.Hooks.Exchanged(current.ctx, observe.ExchangeEvent{
					Protocol: "dns", Request: query.Type.String(),
					Server: result.endpoint.server.String(), Address: result.peer.Address, Transport: result.peer.Transport,
				}, result.started, nil)
				return true
			}
			failure := Failure{Stage: "query", Kind: query.Type, Server: result.endpoint.server, Cause: result.err}
			if errors.Is(result.err, ErrNotFound) || errors.Is(result.err, ErrNoData) {
				failure.Stage, failure.Cause = "negative_evidence", negativeEvidence{result.err}
			}
			current.meta.Issues = append(current.meta.Issues, failure)
			failures = append(failures, &failure)
			if errors.Is(result.err, ErrNotFound) || errors.Is(result.err, ErrNoData) {
				if negative != nil && !errors.Is(result.err, negative) {
					conflicting = true
				}
				negative = result.err
				negatives = append(negatives, result)
			}
			return false
		})
	if err != nil {
		return nil, err
	}
	if message != nil {
		return message, nil
	}
	if len(negatives) == len(current.plan) {
		if conflicting {
			return nil, errors.Join(append([]error{ErrInconsistent}, failures...)...)
		}
		for _, result := range negatives {
			retention = min(retention, dnswire.AnswerTTL(result.message, time.Duration(1<<63-1)))
			if client.options.Summary != nil {
				summary.Responses = append(summary.Responses, summaryResponse(result))
			}
			current.used[result.endpoint] = struct{}{}
			current.meta.Answers = append(current.meta.Answers, Answer{result.endpoint.server, query.Type, current.meta.Generation})
			client.options.Hooks.Exchanged(current.ctx, observe.ExchangeEvent{
				Protocol: "dns", Request: query.Type.String(),
				Server: result.endpoint.server.String(), Address: result.peer.Address, Transport: result.peer.Transport,
			}, result.started, nil)
		}
		if len(summary.Responses) == 1 {
			summary.Winner = summary.Responses[0]
		}
		return negatives[0].message, errors.Join(append([]error{negative}, failures...)...)
	}
	return nil, errors.Join(append([]error{ErrUnavailable}, failures...)...)
}

func (client *Client) Query(ctx context.Context, name string, kind dnsmessage.Type) (result Result, err error) {
	ctx, observed := client.options.Hooks.StartOperation(ctx, "dns_query")
	defer func() { observed(err) }()
	query, current, err := client.startLookup(ctx, name, kind, "query")
	if err != nil {
		return Result{}, err
	}
	started := time.Now()
	defer func() {
		err = client.complete(current, err)
		if err != nil {
			result = Result{}
		}
		client.finish(current, "query", kind, started, err)
	}()
	message, err := client.query(current, query)
	if err != nil {
		return Result{}, err
	}
	return Result{Message: message, Metadata: current.meta}, nil
}
