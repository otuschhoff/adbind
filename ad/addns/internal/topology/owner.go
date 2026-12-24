package topology

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/internal/osdns"
	"github.com/otuschhoff/adbind/ad/observe"
)

// Owner manages the on-demand qualification and lifetime of AD DNS endpoints.
type Owner struct {
	mu                sync.Mutex
	producer          sync.Mutex
	options           Options
	control           *dns.Client
	resolver          *resolver
	locator           *discovery.Locator
	calls             *flight.Group
	budget            *dnswire.Budget
	active            map[*operation]struct{}
	closed            bool
	drained           chan struct{}
	hosts             map[string]host
	servers           map[netip.AddrPort]Server
	generation, token uint64
	cursor            int
	state             Snapshot
}

type operation struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// New validates configuration and creates an owner without network I/O.
func New(options Options) (*Owner, error) {
	if err := prepareOptions(&options); err != nil {
		return nil, err
	}
	budget := options.Budget
	if budget == nil {
		budget = dnswire.NewSharedBudget(options.DNS.MaxAttempts)
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Label == nil {
		options.Label = dnswire.RandomLabel
	}
	options.Bootstrap = slices.Clone(options.Bootstrap)
	if options.SystemServers == nil {
		options.SystemServers = osdns.Servers
	}
	owner := &Owner{
		options: options,
		budget:  budget, active: make(map[*operation]struct{}), drained: make(chan struct{}),
		hosts: make(map[string]host), servers: make(map[netip.AddrPort]Server), generation: 1,
		calls: flight.NewWithTimeout(observe.Hooks{}, options.RefreshTimeout),
	}
	if len(options.Bootstrap) != 0 && slices.Contains(options.BootstrapMethods, BootstrapExplicit) {
		if err := owner.configureControl(options.Bootstrap); err != nil {
			return nil, err
		}
	}
	return owner, nil
}

func prepareOptions(options *Options) error {
	if err := options.DNS.HostPolicies.Validate(); err != nil {
		return fmt.Errorf("validate topology host policies: %w", err)
	}
	methods, err := bootstrapMethods(options.BootstrapMethods)
	if err != nil {
		return err
	}
	options.BootstrapMethods = methods
	options.Domain, options.Site = normalize(options.Domain), normalize(options.Site)
	options.RecursionProbeZone = normalize(options.RecursionProbeZone)
	if err := validateNames(options); err != nil {
		return err
	}
	if len(options.DNS.Servers) != 0 {
		return fmt.Errorf("%w: use Bootstrap, not data servers", dns.ErrInvalidOptions)
	}
	if err := dnswire.ValidateClientLimits(options.DNS.MaxOperations, options.DNS.MaxAttempts, options.DNS.ConcurrentServers,
		options.DNS.MaxServers, options.DNS.MaxAliases, options.DNS.MaxRecords, options.DNS.MaxAddresses,
		options.DNS.MaxMessageBytes, options.DNS.Timeout, options.DNS.AttemptTimeout); err != nil {
		return fmt.Errorf("validate topology dns limits: %w", err)
	}
	if err := applyCapacityDefaults(options); err != nil {
		return err
	}
	applyTimingDefaults(options)
	if options.MinSpacing <= 0 || options.Cadence < options.MinSpacing ||
		options.MaxStale < options.Cadence || options.MaxStale > time.Hour ||
		options.RefreshTimeout <= 0 || options.RefreshTimeout > options.DNS.Timeout {
		return fmt.Errorf("%w: invalid refresh/stale/lookup timing relationship", dns.ErrInvalidOptions)
	}
	if options.Budget != nil && (options.Budget.Capacity() < 1 || options.Budget.Capacity() > options.DNS.MaxAttempts) {
		return fmt.Errorf("%w: provided attempt owner exceeds declared capacity", dns.ErrInvalidOptions)
	}
	return nil
}

func validateNames(options *Options) error {
	if !validHost(options.Domain) {
		return fmt.Errorf("%w: invalid AD domain %q", dns.ErrInvalidOptions, options.Domain)
	}
	if _, err := netip.ParseAddr(options.Domain); err == nil {
		return fmt.Errorf("%w: domain cannot be numeric", dns.ErrInvalidOptions)
	}
	if options.Site != "" && (!validHost(options.Site) || strings.Contains(options.Site, ".")) {
		return fmt.Errorf("%w: invalid AD site %q", dns.ErrInvalidOptions, options.Site)
	}
	zone := options.RecursionProbeZone
	checkZone := !options.SkipRecursionProbe || options.RequireProbeZone || zone != ""
	if checkZone && (!validHost(zone) || len(zone) > 228 ||
		zone == options.Domain || strings.HasSuffix(zone, "."+options.Domain)) {
		return fmt.Errorf(
			"%w: invalid RecursionProbeZone %q (must be a valid DNS zone external to AD domain %q)",
			dns.ErrInvalidOptions, zone, options.Domain,
		)
	}
	return nil
}

func applyCapacityDefaults(options *Options) error {
	for _, entry := range []struct {
		value             *int
		fallback, ceiling int
	}{
		{&options.MaxCandidates, DefaultMaxCandidates, 4096},
		{&options.MaxAddressesPerCandidate, 64, 64},
		{&options.ConcurrentProbes, dns.DefaultConcurrentServers, dnswire.MaxConcurrent},
		{&options.DNS.MaxServers, dns.DefaultMaxServers, dnswire.MaxServers},
		{&options.DNS.MaxOperations, dns.DefaultMaxOperations, dnswire.MaxOperations},
		{&options.DNS.MaxAttempts, dns.DefaultMaxAttempts, dnswire.MaxAttempts},
		{&options.DNS.MaxAddresses, dns.DefaultMaxAddresses, dnswire.MaxAddresses},
	} {
		if *entry.value == 0 {
			*entry.value = entry.fallback
		}
		if *entry.value < 1 || *entry.value > entry.ceiling {
			return fmt.Errorf("%w: topology capacity outside supported bounds", dns.ErrInvalidOptions)
		}
	}
	return nil
}

func applyTimingDefaults(options *Options) {
	if options.DNS.Timeout == 0 {
		options.DNS.Timeout = dns.DefaultTimeout
	}
	if options.DNS.AttemptTimeout == 0 {
		options.DNS.AttemptTimeout = dns.DefaultAttemptTimeout
	}
	if options.DNS.MaxRecords == 0 {
		options.DNS.MaxRecords = dns.DefaultMaxRecords
	}
	if options.DNS.MaxMessageBytes == 0 {
		options.DNS.MaxMessageBytes = dns.DefaultMaxMessageBytes
	}
	if options.Cadence == 0 {
		options.Cadence = DefaultRefresh
	}
	if options.MinSpacing == 0 {
		options.MinSpacing = DefaultSpacing
	}
	if options.MaxStale == 0 {
		options.MaxStale = DefaultStale
	}
	if options.RefreshTimeout == 0 {
		options.RefreshTimeout = min(DefaultRefreshTimeout, options.DNS.Timeout)
	}
}

func (owner *Owner) configureControl(servers []netip.AddrPort) error {
	if owner.control != nil {
		if err := owner.control.SetServers(servers); err != nil {
			return fmt.Errorf("update topology bootstrap servers: %w", err)
		}
		return nil
	}
	options := owner.options
	controlOptions := options.DNS
	controlOptions.Servers, controlOptions.MaxServers = slices.Clone(servers), dnswire.MaxServers
	controlOptions.MaxOperations = dns.DefaultMaxOperations
	if hook := options.DNS.Summary; hook != nil {
		controlOptions.Summary = func(event dns.SummaryEvent) {
			event.Purpose = dns.PurposeBootstrap
			hook(event)
		}
	}
	controlOptions.Observe = func(event dns.Event) {
		if event.Stage == "attempt" {
			owner.mu.Lock()
			owner.state.LastAttempts++
			owner.mu.Unlock()
		}
		if hook := options.DNS.Observe; hook != nil {
			hook(event)
		}
	}
	client, err := dns.New(controlOptions)
	if err != nil {
		return fmt.Errorf("create topology dns client: %w", err)
	}
	adapter := &resolver{client: client, budget: owner.budget, limit: options.MaxAddressesPerCandidate}
	locator, err := discovery.New(discovery.Options{
		Domain: options.Domain, Site: options.Site, Resolver: adapter, MaxControllers: options.MaxCandidates,
	})
	if err != nil {
		return errors.Join(err, client.Close(context.Background()))
	}
	owner.control, owner.resolver, owner.locator = client, adapter, locator
	return nil
}

func (owner *Owner) begin(ctx context.Context) (*operation, error) {
	if err := dnswire.ContextError(ctx); err != nil {
		return nil, fmt.Errorf("admit topology operation: %w", err)
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return nil, dns.ErrClosed
	}
	if len(owner.active) >= owner.options.DNS.MaxOperations {
		return nil, dns.ErrCapacity
	}
	work, cancel := context.WithTimeout(ctx, owner.options.DNS.Timeout)
	current := &operation{work, cancel}
	owner.active[current] = struct{}{}
	return current, nil
}

func (owner *Owner) finish(current *operation) {
	current.cancel()
	owner.mu.Lock()
	defer owner.mu.Unlock()
	delete(owner.active, current)
	if owner.closed && len(owner.active) == 0 {
		select {
		case <-owner.drained:
		default:
			close(owner.drained)
		}
	}
}

func (owner *Owner) refresh(ctx context.Context, force bool) error {
	owner.mu.Lock()
	now := owner.options.Now()
	due := !now.Before(owner.state.NextRefresh)
	for _, server := range owner.servers {
		if !now.Before(server.Expires) {
			due = true
		}
	}
	allowed := !now.Before(owner.state.NextRetry)
	owner.mu.Unlock()
	if (!force && !due) || !allowed {
		return nil
	}
	_, err, _ := owner.calls.Do(ctx, "topology", func(work context.Context) (any, error) {
		owner.producer.Lock()
		defer owner.producer.Unlock()
		work, cancel := context.WithTimeout(work, owner.options.RefreshTimeout)
		defer cancel()
		// Waiters can race the completed producer; recheck spacing inside it.
		owner.mu.Lock()
		allowed := !owner.options.Now().Before(owner.state.NextRetry)
		owner.mu.Unlock()
		if !allowed {
			return struct{}{}, nil
		}
		return struct{}{}, owner.produce(work)
	})
	if err != nil {
		return fmt.Errorf("refresh dns topology: %w", err)
	}
	return nil
}

// Ensure reuses qualified servers while eligible and refreshes when due.
func (owner *Owner) Ensure(ctx context.Context) (Plan, error) {
	current, err := owner.begin(ctx)
	if err != nil {
		return Plan{}, err
	}
	defer owner.finish(current)
	err = owner.refresh(current.ctx, false)
	if cause := dnswire.ContextError(current.ctx); cause != nil {
		return Plan{}, fmt.Errorf("ensure dns topology: %w", cause)
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return Plan{}, dns.ErrClosed
	}
	plan := owner.planLocked()
	if len(plan.Servers) == 0 {
		return Plan{}, errors.Join(dns.ErrUnavailable, err, owner.state.LastError)
	}
	return plan, nil
}

// Refresh requests a refresh subject to minimum spacing and returns the resulting view.
func (owner *Owner) Refresh(ctx context.Context) (Result, error) {
	current, err := owner.begin(ctx)
	if err != nil {
		return Result{}, err
	}
	defer owner.finish(current)
	err = owner.refresh(current.ctx, true)
	if cause := dnswire.ContextError(current.ctx); cause != nil {
		err = errors.Join(err, cause)
	}
	result := Result{owner.Snapshot()}
	if err == nil {
		err = result.LastError
	}
	return result, err
}

// Inventory is bounded by retained-address capacity, not selected-server
// policy. A facade can preserve health for an eligible but unselected server.
func (owner *Owner) Inventory() Plan {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	return owner.inventoryLocked()
}

func (owner *Owner) inventoryLocked() Plan {
	plan := Plan{Generation: owner.generation, Issues: slices.Clone(owner.state.Issues)}
	now := owner.options.Now()
	for _, server := range owner.servers {
		if now.Before(server.Expires) {
			plan.Servers = append(plan.Servers, server)
		}
	}
	const defaultDNSPort = 53
	ranks := make(map[netip.AddrPort]int)
	for _, current := range owner.hosts {
		rank := 0
		if current.local {
			rank += 2
		}
		if current.ns {
			rank++
		}
		for _, address := range current.addresses {
			endpoint := netip.AddrPortFrom(address, defaultDNSPort)
			ranks[endpoint] = max(ranks[endpoint], rank)
		}
	}
	slices.SortFunc(plan.Servers, func(a, b Server) int {
		if ranks[a.Address] != ranks[b.Address] {
			return ranks[b.Address] - ranks[a.Address]
		}
		return a.Address.Compare(b.Address)
	})
	return plan
}

func (owner *Owner) planLocked() Plan {
	plan := owner.inventoryLocked()
	if len(plan.Servers) > owner.options.DNS.MaxServers {
		plan.Servers = plan.Servers[:owner.options.DNS.MaxServers]
		plan.Issues = append(plan.Issues, Issue{Stage: "selection", Cause: fmt.Errorf("qualified pool exceeds selected-server limit %d", owner.options.DNS.MaxServers)})
	}
	return plan
}

// Validate checks that the plan's endpoint proofs are still eligible.
func (owner *Owner) Validate(plan Plan) error {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return dns.ErrClosed
	}

	now := owner.options.Now()
	for _, server := range plan.Servers {
		current, ok := owner.servers[server.Address]
		if !ok || current.Token != server.Token || !now.Before(current.Expires) {
			return dns.ErrTopologyChanged
		}
	}
	if len(plan.Servers) == 0 {
		return dns.ErrUnavailable
	}
	return nil
}

// RequestRefresh attributes endpoint failure without letting stale data work
// invalidate an unrelated generation or revive a removed/reintroduced token.
func (owner *Owner) RequestRefresh(server Server) error {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return dns.ErrClosed
	}
	current, exists := owner.servers[server.Address]
	if !exists || current.Token != server.Token || !owner.options.Now().Before(current.Expires) {
		return dns.ErrTopologyChanged
	}
	owner.state.NextRefresh = owner.options.Now()
	return nil
}

// Snapshot copies the current state without starting discovery.
func (owner *Owner) Snapshot() Snapshot {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	result := owner.state
	plan := owner.planLocked()
	_, waiters := owner.calls.Snapshot()
	result.Generation, result.Closed = owner.generation, owner.closed
	result.ActiveOperations, result.ActiveAttempts, result.FlightWaiters = len(owner.active), owner.budget.Active(), waiters
	result.Candidates, result.Qualified = len(owner.hosts), len(plan.Servers)
	result.Servers = plan.Servers
	result.Issues = plan.Issues
	return result
}

// Close stops admission and drains owned work. Retry if cleanup is incomplete.
func (owner *Owner) Close(ctx context.Context) error {
	owner.mu.Lock()
	owner.closed = true
	for current := range owner.active {
		current.cancel()
	}
	if len(owner.active) == 0 {
		select {
		case <-owner.drained:
		default:
			close(owner.drained)
		}
	}
	drained := owner.drained
	owner.mu.Unlock()
	err := owner.calls.Close(ctx)
	select {
	case <-drained:
	case <-ctx.Done():
		select {
		case <-drained:
		default:
			err = errors.Join(err, ctx.Err())
		}
	}
	if err != nil {
		return errors.Join(dns.ErrCleanupIncomplete, err)
	}
	if owner.locator != nil {
		if err := owner.locator.Close(ctx); err != nil {
			return errors.Join(dns.ErrCleanupIncomplete, err)
		}
	}
	if owner.control != nil {
		if err := owner.control.Close(ctx); err != nil {
			return errors.Join(dns.ErrCleanupIncomplete, err)
		}
	}
	return nil
}
