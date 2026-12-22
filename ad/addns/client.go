package addns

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

	"github.com/otuschhoff/adbind/ad/addns/internal/topology"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

const (
	maxAllowedAttempts   = 128
	maxAllowedOperations = 1024
)

type operation struct {
	ctx      context.Context
	caller   context.Context
	cancel   context.CancelFunc
	used     topology.Plan
	control  bool
	evidence *lookupEvidence
}

// Client must not be copied. Close stops admission and cancels/joins owned
// work; an incomplete drain can be retried. Borrowed dialers/hooks survive it.
type Client struct {
	mu                sync.Mutex
	options           Options
	topology          *topology.Owner
	data              *dns.Client
	budget            *dnswire.Budget
	active            map[*operation]struct{}
	activeData        int
	closed            bool
	drained           chan struct{}
	poolGeneration    uint64
	poolTokens        map[netip.AddrPort]uint64
	diagnosticRunning bool
	nextDiagnostic    time.Time
}

// New validates options and creates a client without discovering or dialing DNS servers.
func New(options Options) (*Client, error) {
	switch options.QualificationPolicy {
	case "", QualificationOptimistic:
		options.QualificationPolicy = QualificationOptimistic
	case QualificationNamespaceAndRecursion, QualificationNamespaceOnly:
	default:
		return nil, fmt.Errorf("%w: unsupported DNS qualification policy", ErrInvalidOptions)
	}
	if err := validateDiagnostics(&options); err != nil {
		return nil, err
	}
	if options.DNS.MaxAttempts == 0 {
		options.DNS.MaxAttempts = dns.DefaultMaxAttempts
	}
	if options.DNS.MaxOperations == 0 {
		options.DNS.MaxOperations = dns.DefaultMaxOperations
	}
	if options.DNS.Timeout == 0 {
		options.DNS.Timeout = dns.DefaultTimeout
	}
	// Validate capacities before allocating channel-backed owners.
	if options.DNS.MaxAttempts < 1 || options.DNS.MaxAttempts > maxAllowedAttempts ||
		options.DNS.MaxOperations < 1 || options.DNS.MaxOperations > maxAllowedOperations {
		return nil, fmt.Errorf("%w: operation/attempt capacity outside supported bounds", ErrInvalidOptions)
	}
	budget := dnswire.NewSharedBudget(options.DNS.MaxAttempts)
	var methods []topology.BootstrapMethod
	if options.BootstrapMethods != nil {
		methods = make([]topology.BootstrapMethod, len(options.BootstrapMethods))
		for i, method := range options.BootstrapMethods {
			methods[i] = topology.BootstrapMethod(method)
		}
	}
	owner, err := topology.New(topology.Options{
		Domain: options.Domain, Site: options.Site, RecursionProbeZone: options.RecursionProbeZone,
		Bootstrap: options.Bootstrap, BootstrapMethods: methods, DNS: options.DNS, MaxCandidates: options.MaxCandidates,
		MaxAddressesPerCandidate: options.MaxAddressesPerCandidate, ConcurrentProbes: options.ConcurrentProbes,
		RefreshTimeout: options.RefreshTimeout, Cadence: options.Cadence, MinSpacing: options.MinSpacing,
		MaxStale: options.MaxStale, Budget: budget,
		SkipRecursionProbe: options.QualificationPolicy != QualificationNamespaceAndRecursion,
		RequireProbeZone:   options.Diagnostics.Enabled,
	})
	if err != nil {
		return nil, fmt.Errorf("create dns topology owner: %w", err)
	}
	options.Domain = strings.ToLower(strings.TrimSuffix(options.Domain, "."))
	options.RecursionProbeZone = strings.ToLower(strings.TrimSuffix(options.RecursionProbeZone, "."))
	options.Bootstrap = slices.Clone(options.Bootstrap)
	options.BootstrapMethods = slices.Clone(options.BootstrapMethods)
	return &Client{
		options: options, topology: owner, budget: budget,
		active: make(map[*operation]struct{}), drained: make(chan struct{}),
		poolTokens: make(map[netip.AddrPort]uint64),
	}, nil
}

func (client *Client) begin(ctx context.Context, control bool) (*operation, error) {
	if err := dnswire.ContextError(ctx); err != nil {
		return nil, fmt.Errorf("admit dns operation: %w", err)
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return nil, ErrClosed
	}
	if len(client.active) >= client.options.DNS.MaxOperations {
		return nil, ErrCapacity
	}
	if !control && client.options.DNS.MaxOperations > 1 && client.activeData >= client.options.DNS.MaxOperations-1 {
		return nil, ErrCapacity
	}
	work, cancel := context.WithTimeout(ctx, client.options.DNS.Timeout)
	current := &operation{ctx: work, caller: ctx, cancel: cancel, control: control}
	client.active[current] = struct{}{}
	if !control {
		client.activeData++
	}
	return current, nil
}

func (client *Client) finish(current *operation) {
	current.cancel()
	client.mu.Lock()
	defer client.mu.Unlock()
	if _, existed := client.active[current]; existed {
		delete(client.active, current)
		if !current.control {
			client.activeData--
		}
	}
	if client.closed && len(client.active) == 0 {
		select {
		case <-client.drained:
		default:
			close(client.drained)
		}
	}
}

func (client *Client) synchronize(plan topology.Plan) (*dns.Client, error) {
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return nil, ErrClosed
	}
	if err := client.topology.Validate(plan); err != nil {
		return nil, fmt.Errorf("validate dns server plan: %w", err)
	}
	servers := make([]netip.AddrPort, 0, len(plan.Servers))
	for _, server := range plan.Servers {
		servers = append(servers, server.Address)
	}
	if client.data == nil {
		options := client.options.DNS
		options.Servers = servers
		owner, err := dns.New(options)
		if err != nil {
			return nil, fmt.Errorf("create dns data client: %w", err)
		}
		client.data = owner
	}
	if plan.Generation >= client.poolGeneration {
		if err := client.data.SetServers(servers); err != nil {
			return nil, fmt.Errorf("update dns data servers: %w", err)
		}
		client.poolGeneration = plan.Generation
		client.poolTokens = make(map[netip.AddrPort]uint64, len(plan.Servers))
		for _, server := range plan.Servers {
			client.poolTokens[server.Address] = server.Token
		}
	}
	return client.data, nil
}

func (client *Client) prepare(current *operation) (context.Context, *dns.Client, topology.Plan, error) {
	workCtx, observed := client.options.DNS.Hooks.StartOperation(current.ctx, "dns_topology")
	plan, err := client.topology.Ensure(workCtx)
	observed(err)
	if err != nil {
		return nil, nil, topology.Plan{}, fmt.Errorf("prepare dns topology: %w", err)
	}
	owner, err := client.synchronize(plan)
	if err != nil {
		return nil, nil, topology.Plan{}, err
	}
	policy := client.lookupPolicy(current, plan)
	work := dnswire.WithQueryPolicy(dnswire.WithBudget(current.ctx, client.budget), policy)
	if client.options.Diagnostics.Enabled {
		current.evidence = newLookupEvidence(client, current, plan)
		work = dnswire.WithFailureTrace(work, dnswire.FailureTrace{
			LookupID: current.evidence.id, Record: current.evidence.record,
		})
	}
	return work, owner, plan, nil
}

func (client *Client) lookupPolicy(current *operation, plan topology.Plan) dnswire.QueryPolicy {
	byAddress := make(map[netip.AddrPort]topology.Server, len(plan.Servers))
	policy := client.queryPolicy()
	policy.Generation = plan.Generation
	policy.Servers = make([]dnswire.ServerIdentity, 0, len(plan.Servers))
	for _, server := range plan.Servers {
		byAddress[server.Address] = server
		policy.Servers = append(policy.Servers, dnswire.ServerIdentity{Address: server.Address, Token: server.Token})
	}
	policy.Validate = func(addresses []netip.AddrPort) error {
		used := topology.Plan{
			Generation: plan.Generation,
			Servers:    make([]topology.Server, 0, len(addresses)),
		}
		for _, address := range addresses {
			server, exists := byAddress[address]
			if !exists {
				return ErrTopologyChanged
			}
			used.Servers = append(used.Servers, server)
		}
		return client.topology.Validate(used)
	}
	policy.Failed = func(address netip.AddrPort, cause error) {
		if server, exists := byAddress[address]; exists {
			client.attributeLookupFailure(server, plan.Generation, cause)
		}
	}
	policy.Contributors = func(addresses []netip.AddrPort) {
		current.used = topology.Plan{
			Generation: plan.Generation,
			Servers:    make([]topology.Server, 0, len(addresses)),
		}
		for _, address := range addresses {
			current.used.Servers = append(current.used.Servers, byAddress[address])
		}
	}
	inventory := client.topology.Inventory()
	policy.InventoryGeneration = inventory.Generation
	policy.Inventory = make([]dnswire.ServerIdentity, 0, len(inventory.Servers))
	for _, server := range inventory.Servers {
		policy.Inventory = append(policy.Inventory, dnswire.ServerIdentity{Address: server.Address, Token: server.Token})
	}
	return policy
}

func (client *Client) attributeLookupFailure(server topology.Server, generation uint64, cause error) {
	err := client.topology.RequestRefresh(server)
	if err == nil || errors.Is(err, ErrClosed) || errors.Is(err, ErrTopologyChanged) {
		return
	}
	if hook := client.options.DNS.Observe; hook != nil {
		hook(dns.Event{Stage: "refresh_attribution", Server: server.Address, Generation: generation, Err: errors.Join(cause, err)})
	}
}

func (client *Client) publication(current *operation, err error) error {
	client.mu.Lock()
	closed := client.closed
	client.mu.Unlock()
	if closed {
		return errors.Join(ErrClosed, current.ctx.Err())
	}
	if cause := dnswire.ContextError(current.ctx); cause != nil {
		return fmt.Errorf("publish dns result: %w", cause)
	}
	if len(current.used.Servers) > 0 {
		if guard := client.topology.Validate(current.used); guard != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoData) {
				return fmt.Errorf("validate dns result topology: %w", guard)
			}
			return errors.Join(guard, err)
		}
	}
	return err
}

func addIssues(meta *dns.Metadata, plan topology.Plan) {
	issues := make([]dns.Failure, 0, len(plan.Issues)+len(meta.Issues))
	for _, issue := range plan.Issues {
		issues = append(issues, dns.Failure{Stage: "topology_" + issue.Stage, Server: issue.Server, Cause: issue.Cause})
	}
	meta.Issues = append(issues, meta.Issues...)
}

// Query resolves a DNS question using qualified domain servers.
func (client *Client) Query(ctx context.Context, name string, kind dnsmessage.Type) (dns.Result, error) {
	if client == nil {
		return dns.Result{}, ErrClosed
	}
	ctx, observed := client.options.DNS.Hooks.StartOperation(ctx, "ad_dns_query")
	var resultErr error
	defer func() { observed(resultErr) }()
	current, work, owner, plan, err := client.startLookup(ctx, name, kind, "query")
	if err != nil {
		resultErr = err
		return dns.Result{}, resultErr
	}
	defer client.finish(current)
	result, err := owner.Query(work, name, kind)
	if err = client.publication(current, err); err != nil {
		resultErr = client.lookupError(current, err)
		return dns.Result{}, resultErr
	}
	addIssues(&result.Metadata, plan)
	return result, nil
}

// LookupHost resolves addresses using the configured host lookup policy and qualified domain servers.
func (client *Client) LookupHost(ctx context.Context, name string) (dns.HostResult, error) {
	if client == nil {
		return dns.HostResult{}, ErrClosed
	}
	ctx, observed := client.options.DNS.Hooks.StartOperation(ctx, "ad_dns_lookup_host")
	var resultErr error
	defer func() { observed(resultErr) }()
	current, work, owner, plan, err := client.startLookup(ctx, name, dnsmessage.TypeA, "lookup_host")
	if err != nil {
		resultErr = err
		return dns.HostResult{}, resultErr
	}
	defer client.finish(current)
	result, err := owner.LookupHost(work, name)
	if err = client.publication(current, err); err != nil {
		resultErr = client.lookupError(current, err)
		return dns.HostResult{}, resultErr
	}
	addIssues(&result.Metadata, plan)
	return result, nil
}

// LookupSRV resolves service records using qualified domain servers.
func (client *Client) LookupSRV(ctx context.Context, name string) (dns.SRVResult, error) {
	if client == nil {
		return dns.SRVResult{}, ErrClosed
	}
	ctx, observed := client.options.DNS.Hooks.StartOperation(ctx, "ad_dns_lookup_srv")
	var resultErr error
	defer func() { observed(resultErr) }()
	current, work, owner, plan, err := client.startLookup(ctx, name, dnsmessage.TypeSRV, "lookup_srv")
	if err != nil {
		resultErr = err
		return dns.SRVResult{}, resultErr
	}
	defer client.finish(current)
	result, err := owner.LookupSRV(work, name)
	if err = client.publication(current, err); err != nil {
		resultErr = client.lookupError(current, err)
		return dns.SRVResult{}, resultErr
	}
	addIssues(&result.Metadata, plan)
	return result, nil
}

// Refresh requests a topology update and returns the resulting topology view.
func (client *Client) Refresh(ctx context.Context) (TopologyResult, error) {
	if client == nil {
		return TopologyResult{}, ErrClosed
	}
	ctx, observed := client.options.DNS.Hooks.StartOperation(ctx, "ad_dns_refresh")
	var resultErr error
	defer func() { observed(resultErr) }()
	current, err := client.begin(ctx, true)
	if err != nil {
		resultErr = err
		return TopologyResult{}, resultErr
	}
	defer client.finish(current)
	result, err := client.topology.Refresh(current.ctx)
	snapshot := topologyResult(result.Snapshot)
	resultErr = client.publication(current, err)
	return snapshot, resultErr
}

func topologyResult(snapshot topology.Snapshot) TopologyResult {
	result := TopologyResult{
		Generation: snapshot.Generation, Candidates: snapshot.Candidates, Qualified: snapshot.Qualified,
		Unverified: snapshot.Unverified, Retired: snapshot.Retired, LastProbes: snapshot.LastProbes, LastAttempts: snapshot.LastAttempts,
		MembershipComplete: snapshot.MembershipComplete, LastAttempt: snapshot.LastAttempt, LastSuccess: snapshot.LastSuccess,
		NextRefresh: snapshot.NextRefresh, NextRetry: snapshot.NextRetry, LastError: snapshot.LastError,
		Servers: make([]Server, 0, len(snapshot.Servers)),
		Issues:  make([]TopologyIssue, 0, len(snapshot.Issues)),
	}
	for _, server := range snapshot.Servers {
		result.Servers = append(result.Servers, Server{server.Address, server.Token, server.QualifiedAt, server.MembershipAt, server.AddressAt, server.Expires})
	}
	for _, issue := range snapshot.Issues {
		result.Issues = append(result.Issues, TopologyIssue{issue.Stage, issue.Host, issue.Server, issue.Cause})
	}
	return result
}

// Snapshot returns the current client and topology state without initiating network work.
func (client *Client) Snapshot() Snapshot {
	if client == nil {
		return Snapshot{Closed: true}
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	top := client.topology.Snapshot()
	result := Snapshot{Closed: client.closed, ActiveOperations: len(client.active), ActiveAttempts: client.budget.Active(), Topology: topologyResult(top)}
	if client.data != nil {
		result.Data = client.data.Snapshot()
		result.Data.ActiveAttempts = result.ActiveAttempts
		eligible := make([]dns.EndpointState, 0, len(result.Data.Servers))
		for _, current := range result.Data.Servers {
			for _, server := range top.Servers {
				if server.Address == current.Server && client.poolTokens[current.Server] == server.Token {
					eligible = append(eligible, current)
					break
				}
			}
		}
		result.Data.Servers = eligible
	}
	return result
}

// Close stops admission and cancels and drains owned work. Retry if cleanup is incomplete.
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
	done, owner := client.drained, client.data
	client.mu.Unlock()
	var err error
	if owner != nil {
		err = owner.Close(ctx)
	}
	err = errors.Join(err, client.topology.Close(ctx))
	select {
	case <-done:
	default:
		select {
		case <-done:
		case <-ctx.Done():
			select {
			case <-done:
			default:
				err = errors.Join(err, ctx.Err())
			}
		}
	}
	if err != nil {
		return errors.Join(ErrCleanupIncomplete, err)
	}
	return nil
}
