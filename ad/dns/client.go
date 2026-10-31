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

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"golang.org/x/net/dns/dnsmessage"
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
}

type operation struct {
	ctx    context.Context
	cancel context.CancelFunc
	plan   []*endpoint
	used   map[*endpoint]struct{}
	meta   Metadata
}

type Client struct {
	mu         sync.Mutex
	options    Options
	endpoints  map[netip.AddrPort]*endpoint
	order      []*endpoint
	generation uint64
	active     map[*operation]struct{}
	closed     bool
	drained    chan struct{}
	budget     *dnswire.Budget
	now        func() time.Time
}

func normalizeOptions(options Options) (Options, error) {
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
	result := Snapshot{Generation: client.generation, Closed: client.closed,
		ActiveOperations: len(client.active), ActiveAttempts: client.budget.Active()}
	for _, current := range client.order {
		result.Servers = append(result.Servers, EndpointState{current.server, current.failures, current.next})
	}
	return result
}

func (client *Client) begin(ctx context.Context) (*operation, error) {
	if err := contextFailure(ctx); err != nil {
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
	current := &operation{ctx: work, cancel: cancel, plan: slices.Clone(client.order),
		used: make(map[*endpoint]struct{}), meta: Metadata{Generation: client.generation}}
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
	for used := range current.used {
		if client.endpoints[used.server] != used {
			return ErrTopologyChanged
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
	switch kind {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeSRV, dnsmessage.TypeMX,
		dnsmessage.TypeTXT, dnsmessage.TypeNS, dnsmessage.TypeSOA, dnsmessage.TypePTR, dnsmessage.TypeCNAME:
	default:
		return dnsmessage.Question{}, fmt.Errorf("%w: unsupported query type", ErrInvalidOptions)
	}
	if name == "" {
		return dnsmessage.Question{}, fmt.Errorf("%w: empty query name", ErrInvalidOptions)
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	if len(name) > 254 {
		return dnsmessage.Question{}, fmt.Errorf("%w: oversized query name", ErrInvalidOptions)
	}
	if name != "." {
		for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			if len(label) == 0 || len(label) > 63 {
				return dnsmessage.Question{}, fmt.Errorf("%w: invalid query label", ErrInvalidOptions)
			}
			for _, value := range label {
				switch {
				case value >= 'a' && value <= 'z', value >= 'A' && value <= 'Z',
					value >= '0' && value <= '9', value == '_', value == '-':
				default:
					return dnsmessage.Question{}, fmt.Errorf("%w: non-ASCII or invalid query label", ErrInvalidOptions)
				}
			}
		}
	}
	normalized, err := dnsmessage.NewName(strings.ToLower(name))
	if err != nil {
		return dnsmessage.Question{}, errors.Join(ErrInvalidOptions, err)
	}
	return dnsmessage.Question{Name: normalized, Type: kind, Class: dnsmessage.ClassINET}, nil
}

type outcome struct {
	endpoint *endpoint
	message  *dnsmessage.Message
	err      error
}

// Provisional observations must not make an unavailable/inconsistent operation
// match an absence sentinel through errors.Is.
type negativeEvidence struct{ status error }

func contextFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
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
	release, err := client.budget.Acquire(ctx)
	if err != nil {
		result.err = err
		return result
	}
	defer release()
	client.mu.Lock()
	if client.endpoints[target.server] != target {
		result.err = ErrTopologyChanged
	} else if target.next.After(client.now()) {
		result.err = fmt.Errorf("%w: endpoint in backoff", ErrUnavailable)
	}
	if result.err != nil {
		client.mu.Unlock()
		return result
	}
	target.started++
	token := target.started
	client.mu.Unlock()
	started := time.Now()
	attempt, cancel := context.WithTimeout(ctx, client.options.AttemptTimeout)
	result.message, result.err = dnswire.Exchange(attempt, target.server.String(), query, dnswire.Dial(client.options.DialContext),
		dnswire.Limits{MessageBytes: client.options.MaxMessageBytes, Records: client.options.MaxRecords})
	cancel()
	if result.err == nil {
		result.message.AuthenticData = false
		result.err = responseOutcome(result.message, query, client.options.MaxAliases)
	}
	client.mu.Lock()
	if client.endpoints[target.server] == target && token >= target.finished && contextFailure(ctx) == nil &&
		!errors.Is(result.err, context.Canceled) && !errors.Is(result.err, ErrCapacity) {
		target.finished = token
		if result.err == nil || errors.Is(result.err, ErrNoData) || errors.Is(result.err, ErrNotFound) {
			target.failures, target.next = 0, time.Time{}
		} else {
			target.failures = min(target.failures+1, 16)
			delay := min(maxBackoff, initialBackoff<<min(target.failures-1, 5))
			target.next = client.now().Add(delay)
		}
	}
	client.mu.Unlock()
	client.observe(Event{Stage: "attempt", Kind: query.Type, Server: target.server, Generation: current.meta.Generation, Duration: time.Since(started), Err: result.err})
	return result
}

func responseOutcome(message *dnsmessage.Message, query dnsmessage.Question, aliasLimit int) error {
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

func (client *Client) query(current *operation, query dnsmessage.Question) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithCancel(current.ctx)
	jobs := make(chan *endpoint, len(current.plan))
	results := make(chan outcome, len(current.plan))
	for _, target := range current.plan {
		jobs <- target
	}
	close(jobs)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	for index := 0; index < min(len(current.plan), client.options.ConcurrentServers); index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					return
				}
				results <- client.attempt(ctx, current, target, query)
			}
		}()
	}
	var failures []error
	var negatives []outcome
	var negative error
	conflicting := false
	for range current.plan {
		select {
		case result := <-results:
			if result.err == nil {
				current.used[result.endpoint] = struct{}{}
				current.meta.Answers = append(current.meta.Answers, Answer{result.endpoint.server, query.Type, current.meta.Generation})
				return result.message, nil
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
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if len(negatives) == len(current.plan) {
		if conflicting {
			return nil, errors.Join(append([]error{ErrInconsistent}, failures...)...)
		}
		for _, result := range negatives {
			current.used[result.endpoint] = struct{}{}
			current.meta.Answers = append(current.meta.Answers, Answer{result.endpoint.server, query.Type, current.meta.Generation})
		}
		return nil, errors.Join(append([]error{negative}, failures...)...)
	}
	return nil, errors.Join(append([]error{ErrUnavailable}, failures...)...)
}

func (client *Client) Query(ctx context.Context, name string, kind dnsmessage.Type) (result Result, err error) {
	query, err := question(name, kind)
	if err != nil {
		return Result{}, err
	}
	current, err := client.begin(ctx)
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
