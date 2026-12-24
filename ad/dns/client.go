package dns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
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

// Client queries explicitly configured DNS servers and tracks their health.
type Client struct {
	mu              sync.Mutex
	options         Options
	summaryFunc     func(context.Context, SummaryEvent)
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
		return Options{}, fmt.Errorf("validate DNS client limits: %w", err)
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
	const minDNSHeaderBytes = 12
	if options.MaxMessageBytes < minDNSHeaderBytes {
		return Options{}, fmt.Errorf("%w: message limit smaller than DNS header", ErrInvalidOptions)
	}
	if err := normalizeSummaryAndTimeouts(&options); err != nil {
		return Options{}, err
	}
	return options, nil
}

func normalizeSummaryAndTimeouts(options *Options) error {
	if options.Timeout == 0 {
		options.Timeout = DefaultTimeout
	}
	if options.AttemptTimeout == 0 {
		options.AttemptTimeout = DefaultAttemptTimeout
	}
	if options.Timeout < 0 || options.Timeout > maxTimeout || options.AttemptTimeout < 0 || options.AttemptTimeout > maxAttemptTimeout {
		return fmt.Errorf("%w: timeout outside supported bounds", ErrInvalidOptions)
	}
	if options.Summary != nil && options.SummaryContext != nil {
		return fmt.Errorf("%w: set either Summary or SummaryContext, not both", ErrInvalidOptions)
	}
	if options.Hooks.Component() == "" {
		options.Hooks = options.Hooks.WithComponent("dns")
	}
	return nil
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

// New constructs a client with the supplied options and explicit servers.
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
	summaryFunc := options.SummaryContext
	if summaryFunc == nil && options.Summary != nil {
		hook := options.Summary
		summaryFunc = func(_ context.Context, event SummaryEvent) { hook(event) }
	}
	client := &Client{
		options: options, summaryFunc: summaryFunc, generation: 1,
		endpoints: make(map[netip.AddrPort]*endpoint, len(servers)),
		order:     make([]*endpoint, 0, len(servers)),
		active:    make(map[*operation]struct{}), drained: make(chan struct{}),
		budget: dnswire.NewBudget(options.MaxAttempts), now: time.Now,
	}
	for _, server := range servers {
		current := &endpoint{server: server}
		client.endpoints[server] = current
		client.order = append(client.order, current)
	}
	return client, nil
}

// SetServers replaces the server list, retaining health for unchanged endpoints.
func (client *Client) SetServers(input []netip.AddrPort) error {
	if client == nil {
		return ErrClosed
	}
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

// Snapshot reports the current server health and operation counts.
func (client *Client) Snapshot() Snapshot {
	if client == nil {
		return Snapshot{Closed: true}
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	result := Snapshot{
		Generation: client.generation, Closed: client.closed,
		ActiveOperations: len(client.active), ActiveAttempts: client.budget.Active(),
		Servers: make([]EndpointState, 0, len(client.order)),
	}
	for _, current := range client.order {
		result.Servers = append(result.Servers, EndpointState{current.server, current.failures, current.next})
	}
	return result
}

// Close stops admission even with an expired context. A later call may finish
// draining a nonconforming borrowed transport; drained clients return nil.
func (client *Client) Close(ctx context.Context) error {
	if client == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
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

// Query sends one DNS question and returns the selected response and its metadata.
func (client *Client) Query(ctx context.Context, name string, kind dnsmessage.Type) (Result, error) {
	if client == nil {
		return Result{}, ErrClosed
	}
	ctx, observed := client.options.Hooks.StartOperation(ctx, "dns_query")
	var err error
	defer func() { observed(err) }()
	query, current, err := client.startLookup(ctx, name, kind, "query")
	if err != nil {
		return Result{}, err
	}
	started := time.Now()
	var result Result
	func() {
		defer func() {
			err = client.complete(current, err)
			client.finish(current, "query", kind, started, err)
		}()
		var message *dnsmessage.Message
		message, err = client.query(current, query)
		if err == nil {
			result = Result{Message: message, Metadata: current.meta}
		}
	}()
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

func (client *Client) begin(ctx context.Context) (*operation, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: missing dns operation context", ErrInvalidOptions)
	}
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
		current.plan, err = client.ownedPlan(policy)
		if err != nil {
			cancel()
			return nil, err
		}
		current.meta.Generation = policy.Generation
	}
	slices.SortStableFunc(current.plan, func(left, right *endpoint) int {
		return cmp.Compare(left.failures, right.failures)
	})
	client.active[current] = struct{}{}
	return current, nil
}

// ownedPlan is called with client.mu held. Validate the entire plan before
// updating the visible endpoints.
func (client *Client) ownedPlan(policy dnswire.QueryPolicy) ([]*endpoint, error) {
	client.retainOwnedInventory(policy)
	plan := make([]*endpoint, 0, len(policy.Servers))
	for _, wanted := range policy.Servers {
		fresh := client.owned[wanted]
		if fresh == nil {
			return nil, ErrTopologyChanged
		}
		plan = append(plan, fresh)
	}
	for _, fresh := range plan {
		client.replaceEndpoint(fresh)
	}
	return plan, nil
}

func (client *Client) retainOwnedInventory(policy dnswire.QueryPolicy) {
	if policy.InventoryGeneration < client.ownedGeneration {
		return
	}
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

func (client *Client) replaceEndpoint(fresh *endpoint) {
	target := client.endpoints[fresh.server]
	if target == fresh {
		return
	}
	client.endpoints[fresh.server] = fresh
	for index, existing := range client.order {
		if existing == target {
			client.order[index] = fresh
		}
	}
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
	if owned {
		return publishOwned(current, policy)
	}
	for used := range current.used {
		if client.endpoints[used.server] != used {
			return ErrTopologyChanged
		}
	}
	return nil
}

func publishOwned(current *operation, policy dnswire.QueryPolicy) error {
	contributors := make([]netip.AddrPort, 0, len(current.used))
	for used := range current.used {
		contributors = append(contributors, used.server)
	}
	if policy.Contributors != nil {
		policy.Contributors(contributors)
	}
	if len(contributors) > 0 {
		if err := policy.Check(contributors); err != nil {
			return wrapDNSOperation("validate DNS contributors", err)
		}
	}
	return nil
}

func question(name string, kind dnsmessage.Type) (dnsmessage.Question, error) {
	query, err := dnswire.Question(name, kind)
	if err != nil {
		return query, fmt.Errorf("build DNS question: %w", err)
	}
	return query, nil
}

type outcome struct {
	endpoint *endpoint
	message  *dnsmessage.Message
	err      error
	peer     transportconn.Peer
	started  time.Time
}

type attemptState struct {
	policy      dnswire.QueryPolicy
	owned       bool
	token       uint64
	retryFamily bool
}

// Provisional observations must not make an unavailable/inconsistent operation
// match an absence sentinel through errors.Is.
type negativeEvidence struct{ status error }

func contextFailure(ctx context.Context) error {
	if err := dnswire.ContextError(ctx); err != nil {
		return wrapDNSOperation("check DNS context", err)
	}
	return nil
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
	state := client.startAttempt(ctx, current, query.Type, &result)
	if result.err != nil {
		return result
	}
	started := time.Now()
	result.started = started
	attempt, cancel := context.WithTimeout(ctx, client.options.AttemptTimeout)
	result.message, result.peer, result.err = dnswire.ExchangeWithPeer(
		dnswire.WithHooks(attempt, client.options.Hooks),
		target.server.String(),
		query,
		dnswire.Dial(client.options.DialContext),
		dnswire.Limits{MessageBytes: client.options.MaxMessageBytes, Records: client.options.MaxRecords},
	)
	cancel()
	if result.err == nil {
		result.message.AuthenticData = false
		if state.owned && !state.policy.Recursive(result.message, query) {
			result.err = fmt.Errorf("%w: unusable recursive response", ErrUnavailable)
		} else {
			result.err = responseOutcome(ctx, result.message, query, client.options.MaxAliases)
		}
	}
	client.traceAttemptFailure(ctx, state.policy, query, result)
	eligible := client.finishAttempt(ctx, current, query.Type, result, state)
	if state.owned && eligible && state.policy.Failed != nil && result.err != nil &&
		contextFailure(ctx) == nil && !isNegativeAnswer(result.err) && affectsEndpointHealth(result.err) {
		state.policy.Failed(target.server, result.err)
	}
	client.observe(Event{Stage: "attempt", Kind: query.Type, Server: target.server, Generation: current.meta.Generation, Duration: time.Since(started), Err: result.err})
	return result
}

func (client *Client) startAttempt(
	ctx context.Context,
	current *operation,
	kind dnsmessage.Type,
	result *outcome,
) attemptState {
	client.mu.Lock()
	defer client.mu.Unlock()
	target := result.endpoint
	policy, owned := dnswire.Policy(ctx)
	retryFamily := kind != current.hostKind && current.hostFailures[target] != 0 &&
		current.hostFailures[target] == target.finished
	if !owned && client.endpoints[target.server] != target {
		result.err = ErrTopologyChanged
		return attemptState{}
	}
	if target.next.After(client.now()) && !retryFamily {
		result.err = fmt.Errorf("%w: endpoint in backoff", ErrUnavailable)
		return attemptState{}
	}
	if owned {
		result.err = policy.Check([]netip.AddrPort{target.server})
		if result.err != nil {
			return attemptState{}
		}
	}
	target.started++
	return attemptState{policy: policy, owned: owned, token: target.started, retryFamily: retryFamily}
}

func (client *Client) traceAttemptFailure(ctx context.Context, policy dnswire.QueryPolicy, query dnsmessage.Question, result outcome) {
	if trace, ok := dnswire.Trace(ctx); ok && result.err != nil &&
		!isNegativeAnswer(result.err) &&
		!errors.Is(result.err, context.Canceled) && externalQuestion(policy, result.message, query, client.options.MaxAliases) {
		event := dnswire.FailureEvidence{
			QuestionID: trace.QuestionID, Server: result.endpoint.server,
			Address: result.peer.Address, Transport: result.peer.Transport, Kind: failureKind(result.err, result.message),
		}
		if result.message != nil {
			event.RCode, event.HasResponse = result.message.RCode, true
		}
		trace.Record(event)
	}
}

func (client *Client) finishAttempt(
	ctx context.Context,
	current *operation,
	kind dnsmessage.Type,
	result outcome,
	state attemptState,
) bool {
	client.mu.Lock()
	defer client.mu.Unlock()
	target := result.endpoint
	eligible := !state.owned || state.policy.Check([]netip.AddrPort{target.server}) == nil
	currentTarget := client.endpoints[target.server] == target
	if state.owned {
		currentTarget = client.owned[dnswire.ServerIdentity{Address: target.server, Token: target.identity}] == target
	}
	if !currentTarget || state.token < target.finished || contextFailure(ctx) != nil ||
		!eligible || !affectsEndpointHealth(result.err) {
		return eligible
	}
	target.finished = state.token
	if result.err == nil || errors.Is(result.err, ErrNoData) || errors.Is(result.err, ErrNotFound) {
		target.failures, target.next = 0, time.Time{}
		return eligible
	}
	if !state.retryFamily && (kind == current.hostKind || !current.hostAnswers[target.server]) {
		client.backOff(current, target, kind, state.token)
	}
	return eligible
}

func (client *Client) backOff(current *operation, target *endpoint, kind dnsmessage.Type, token uint64) {
	// Callers leave a resolver that served validated addresses usable even
	// if its other address family is broken.
	const (
		maxEndpointFailures = 16
		maxBackoffShift     = 5
	)
	target.failures = min(target.failures+1, maxEndpointFailures)
	delay := min(maxBackoff, initialBackoff<<min(target.failures-1, maxBackoffShift))
	target.next = client.now().Add(delay)
	if kind == current.hostKind && current.hostFailures != nil {
		// This lookup may still try the other family after its own failure.
		// A newer completion must retain authority over backoff.
		current.hostFailures[target] = token
	}
}

func affectsEndpointHealth(err error) bool {
	return !errors.Is(err, context.Canceled) && !errors.Is(err, ErrCapacity) &&
		!errors.Is(err, ErrTopologyChanged) && !errors.Is(err, dnswire.ErrNamespaceScope)
}

func isNegativeAnswer(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoData)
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
	isNameError := message.RCode == dnsmessage.RCodeNameError
	if !isNameError && message.RCode != dnsmessage.RCodeSuccess {
		return fmt.Errorf("%w: response code %d", ErrUnavailable, message.RCode)
	}
	records, alias, err := answerData(message, query)
	if err != nil {
		return err
	}
	if !isNameError && (len(records) > 0 || alias != "") {
		return nil
	}
	if len(records) > 0 {
		return ErrInconsistent
	}
	proofName := query.Name.String()
	if alias != "" {
		proofName, err = negativeProofName(message, query, alias, aliasLimit)
		if err != nil {
			return err
		}
	}
	return verifyNegativeProof(ctx, message, query.Type, proofName)
}

func negativeProofName(message *dnsmessage.Message, query dnsmessage.Question, alias string, aliasLimit int) (string, error) {
	proofName := query.Name.String()
	seen := map[string]bool{proofName: true}
	for alias != "" {
		if len(seen) > aliasLimit {
			return "", ErrCapacity
		}
		if seen[alias] {
			return "", ErrInconsistent
		}
		seen[alias] = true
		proofName = alias
		target, err := question(alias, query.Type)
		if err != nil {
			return "", malformedName(err)
		}
		records, nextAlias, err := answerData(message, target)
		if err != nil {
			return "", err
		}
		if len(records) != 0 {
			return "", ErrInconsistent
		}
		alias = nextAlias
	}
	return proofName, nil
}

func verifyNegativeProof(ctx context.Context, message *dnsmessage.Message, kind dnsmessage.Type, proofName string) error {
	if policy, owned := dnswire.Policy(ctx); owned {
		proof, err := question(proofName, kind)
		if err != nil {
			return malformedName(err)
		}
		if !policy.Recursive(message, proof) {
			return fmt.Errorf("%w: terminal negative proof lacks recursive capability", ErrUnavailable)
		}
	}
	if !hasNegativeAuthority(message, proofName) {
		return fmt.Errorf("%w: incomplete negative proof", ErrMalformed)
	}
	if message.RCode == dnsmessage.RCodeNameError {
		return ErrNotFound
	}
	return ErrNoData
}

func hasNegativeAuthority(message *dnsmessage.Message, proofName string) bool {
	if !message.Authoritative && !message.RecursionAvailable {
		return false
	}
	name := strings.ToLower(proofName)
	for i := range message.Authorities {
		resource := &message.Authorities[i]
		if resource.Header.Class != dnsmessage.ClassINET || resource.Header.Type != dnsmessage.TypeSOA {
			continue
		}
		zone := strings.ToLower(resource.Header.Name.String())
		if zone == "." || name == zone || strings.HasSuffix(name, "."+zone) {
			return true
		}
	}
	return false
}

const maxQuestionRetention = time.Duration(math.MaxInt64)

func (client *Client) query(current *operation, query dnsmessage.Question) (*dnsmessage.Message, error) {
	work, observed := client.options.Hooks.StartOperation(current.ctx, "dns_question")
	var response *dnsmessage.Message
	var resultErr error
	defer func() { observed(resultErr) }()
	if work == nil {
		resultErr = fmt.Errorf("%w: missing dns question context", ErrInvalidOptions)
		return nil, resultErr
	}
	race := questionRace{retention: maxQuestionRetention}
	cache := beginQuestionCache(work, query)
	if cache.hit {
		if cache.message == nil {
			resultErr = fmt.Errorf("%w: empty cached response", ErrMalformed)
			return nil, resultErr
		}
		if resultErr = checkQuestion(cache.policy, query); resultErr != nil {
			return nil, resultErr
		}
		resultErr = client.useCachedQuestion(work, current, query, cache.message)
		return cache.message, resultErr
	}
	if cache.owner != nil {
		started := cache.owner.Now()
		defer func() { finishCachedQuestion(work, cache.question, response, resultErr, started, race.retention) }()
	}
	work, questionID, finishTrace := traceQuestion(work)
	if finishTrace != nil {
		defer func() { finishTrace(resultErr) }()
	}
	if hook := client.summaryHook(); hook != nil {
		var finishSummary func(error)
		work, finishSummary = summarizeQuestion(work, current, query, questionID, &race.summary, hook)
		defer func() { finishSummary(resultErr) }()
	}
	response, resultErr = client.raceQuestion(work, current, query, &race)
	return response, resultErr
}

type questionCacheScope struct {
	owner    dnswire.QuestionCache
	policy   dnswire.QueryPolicy
	question dnswire.CachedQuestion
	message  *dnsmessage.Message
	hit      bool
}

func beginQuestionCache(ctx context.Context, query dnsmessage.Question) questionCacheScope {
	cache := dnswire.QuestionCacheFrom(ctx).Cache
	if cache == nil {
		return questionCacheScope{}
	}
	policy, owned := dnswire.Policy(ctx)
	if !owned {
		return questionCacheScope{}
	}
	cached := cache.BeginQuestion(ctx, policy.Generation, query)
	message, hit := cached.Get()
	return questionCacheScope{owner: cache, policy: policy, question: cached, message: message, hit: hit}
}

func (client *Client) useCachedQuestion(
	ctx context.Context,
	current *operation,
	query dnsmessage.Question,
	message *dnsmessage.Message,
) error {
	for _, target := range current.plan {
		current.used[target] = struct{}{}
	}
	return responseOutcome(ctx, message, query, client.options.MaxAliases)
}

func finishCachedQuestion(
	ctx context.Context,
	cached dnswire.CachedQuestion,
	response *dnsmessage.Message,
	err error,
	started time.Time,
	retention time.Duration,
) {
	if (err == nil || isNegativeAnswer(err)) && dnswire.ContextError(ctx) == nil {
		cached.Put(response, started, retention)
		return
	}
	cached.Failed()
}

func traceQuestion(ctx context.Context) (context.Context, uint64, func(error)) {
	trace, ok := dnswire.Trace(ctx)
	if !ok {
		return ctx, 0, nil
	}
	questionID := dnswire.ObservationID()
	failures := &questionFailures{}
	parent := trace.Record
	trace.QuestionID, trace.Record = questionID, failures.record
	return dnswire.WithFailureTrace(ctx, trace), questionID, func(err error) {
		if err == nil || isNegativeAnswer(err) {
			return
		}
		for _, event := range failures.events {
			parent(event)
		}
	}
}

func summarizeQuestion(
	ctx context.Context,
	current *operation,
	query dnsmessage.Question,
	questionID uint64,
	summary *SummaryEvent,
	hook func(context.Context, SummaryEvent),
) (context.Context, func(error)) {
	started := time.Now()
	counts := &dnswire.AttemptCounts{}
	ctx = dnswire.WithAttemptCounts(ctx, counts)
	if questionID == 0 {
		questionID = dnswire.ObservationID()
	}
	*summary = SummaryEvent{
		Scope: observe.ScopeFromContext(ctx), LookupID: current.lookupID, QuestionID: questionID,
		Operation: current.stage, Purpose: summaryPurpose(ctx), Name: query.Name.String(), Type: query.Type,
	}
	return ctx, func(err error) {
		summary.ServersQueried, summary.Attempts = counts.Snapshot()
		summary.Duration, summary.Outcome = time.Since(started), summaryOutcome(err)
		hook(ctx, *summary)
	}
}

func checkQuestion(policy dnswire.QueryPolicy, query dnsmessage.Question) error {
	if err := policy.CheckQuestion(query); err != nil {
		return fmt.Errorf("validate DNS question scope: %w", err)
	}
	return nil
}

type questionRace struct {
	summary     SummaryEvent
	retention   time.Duration
	failures    []error
	negatives   []outcome
	negative    error
	conflicting bool
	message     *dnsmessage.Message
}

func (client *Client) raceQuestion(
	ctx context.Context,
	current *operation,
	query dnsmessage.Question,
	race *questionRace,
) (*dnsmessage.Message, error) {
	if policy, owned := dnswire.Policy(ctx); owned {
		if err := checkQuestion(policy, query); err != nil {
			return nil, err
		}
	}
	err := dnswire.Race(
		ctx,
		current.plan,
		client.options.ConcurrentServers,
		nil,
		func(ctx context.Context, target *endpoint) outcome {
			return client.attempt(ctx, current, target, query)
		},
		func(result outcome) bool {
			if result.err == nil {
				client.acceptPositive(current, query.Type, race, result)
				return true
			}
			race.recordFailure(current, query.Type, result)
			return false
		},
	)
	if err != nil {
		return nil, wrapDNSOperation("race DNS servers", err)
	}
	if race.message != nil {
		return race.message, nil
	}
	if len(race.negatives) != len(current.plan) {
		return nil, errors.Join(append([]error{ErrUnavailable}, race.failures...)...)
	}
	return client.acceptNegatives(current, query.Type, race)
}

func wrapDNSOperation(operation string, err error) error {
	// Preserve the original cancellation and timeout errors for callers.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func (race *questionRace) recordFailure(current *operation, kind dnsmessage.Type, result outcome) {
	failure := Failure{Stage: "query", Kind: kind, Server: result.endpoint.server, Cause: result.err}
	negative := isNegativeAnswer(result.err)
	if negative {
		failure.Stage, failure.Cause = "negative_evidence", negativeEvidence{result.err}
	}
	current.meta.Issues = append(current.meta.Issues, failure)
	race.failures = append(race.failures, &failure)
	if !negative {
		return
	}
	if race.negative != nil && !errors.Is(result.err, race.negative) {
		race.conflicting = true
	}
	race.negative = result.err
	race.negatives = append(race.negatives, result)
}

func (client *Client) acceptPositive(current *operation, kind dnsmessage.Type, race *questionRace, result outcome) {
	current.addAnswer(kind, result.endpoint)
	race.message = result.message
	if client.summaryHook() != nil {
		race.summary.Winner = summaryResponse(result)
		race.summary.Responses = []SummaryResponse{race.summary.Winner}
	}
	client.observeExchange(current, kind, result)
}

func (client *Client) acceptNegatives(current *operation, kind dnsmessage.Type, race *questionRace) (*dnsmessage.Message, error) {
	if race.conflicting {
		return nil, errors.Join(append([]error{ErrInconsistent}, race.failures...)...)
	}
	hasSummary := client.summaryHook() != nil
	if hasSummary {
		race.summary.Responses = make([]SummaryResponse, 0, len(race.negatives))
	}
	for _, result := range race.negatives {
		race.retention = min(race.retention, dnswire.AnswerTTL(result.message, maxQuestionRetention))
		if hasSummary {
			race.summary.Responses = append(race.summary.Responses, summaryResponse(result))
		}
		current.addAnswer(kind, result.endpoint)
		client.observeExchange(current, kind, result)
	}
	if len(race.summary.Responses) == 1 {
		race.summary.Winner = race.summary.Responses[0]
	}
	return race.negatives[0].message, errors.Join(append([]error{race.negative}, race.failures...)...)
}

func (current *operation) addAnswer(kind dnsmessage.Type, target *endpoint) {
	current.used[target] = struct{}{}
	current.meta.Answers = append(current.meta.Answers, Answer{target.server, kind, current.meta.Generation})
}

func (client *Client) observeExchange(current *operation, kind dnsmessage.Type, result outcome) {
	client.options.Hooks.Exchanged(current.ctx, observe.ExchangeEvent{
		Protocol: "dns", Request: kind.String(),
		Server: result.endpoint.server.String(), Address: result.peer.Address, Transport: result.peer.Transport,
	}, result.started, nil)
}
