package adclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/readrace"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

// Errors reported when race options, capacity, or topology prevent a read.
var (
	ErrInvalidRaceOptions = errors.New("invalid AD read race options")
	ErrRaceCapacity       = errors.New("AD read race capacity exceeded or candidates busy")
	ErrRaceTopology       = errors.New("AD read race topology superseded")
)

const (
	defaultRaceCandidates = 3
	maxRaceOperations     = 32
)

// RaceMode determines whether candidate sessions can be reused.
type RaceMode uint8

// RaceSingleUse closes candidate sessions after one read; RacePooled retains eligible sessions for reuse.
const (
	RaceSingleUse RaceMode = iota
	RacePooled
)

// RaceOptions is immutable per racing view. Zero selects single-use sessions,
// three DCs and 32 concurrent operations. Both modes start eligible competing
// reads immediately, including cold connection/bind work when necessary.
// Pooled mode retains at most MaxCandidates sessions, one per logical DC.
// Busy lanes are skipped, never queued or duplicated. There are no background
// probes, prewarming or replenishment requests.
type RaceOptions struct {
	Mode                    RaceMode
	MaxCandidates           int
	MaxConcurrentOperations int
}

type raceSession struct {
	endpoint   discovery.Endpoint
	client     *adldap.Client
	identity   AuthenticationIdentity
	base       string
	provenance EndpointProvenance
	busy       bool
	retired    bool
}

type raceLease struct {
	lane      *raceSession
	token     *discovery.Attempt
	outcome   error
	discard   bool
	ctx       context.Context
	observed  func(error)
	resultErr error
	once      sync.Once
	err       error
}

func (lease *raceLease) release(ctx context.Context, racer *RaceClient, discard bool) error {
	lease.once.Do(func() {
		baseCtx := ctx
		if lease.ctx != nil {
			baseCtx = lease.ctx
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), racer.ReadProfile().OperationTimeout)
		defer cancel()
		if lease.token != nil {
			lease.err = racer.parent.options.Locator.FinishAttempt(*lease.token, lease.outcome)
		}
		lease.err = errors.Join(lease.err, racer.release(cleanup, lease.lane, discard || lease.discard))
		if lease.observed != nil {
			lease.observed(errors.Join(lease.resultErr, lease.err))
		}
	})
	return lease.err
}

// RaceClient borrows the parent's routing, credentials/broker, policy and hooks.
// It owns its sessions, not the parent or its credentials. Close it explicitly;
// parent Close also cancels/drains it before retiring owned credentials.
// Selection is first complete response, not replica consensus or merging.
// Complete empty/absent/ambiguous directory results may win. Mutations and
// password-voting authentication are not exposed through this read-only view.
type RaceClient struct {
	parent     *Client
	options    RaceOptions
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	closed     bool
	active     int
	changed    chan struct{}
	generation uint64
	sessions   map[string]*raceSession
	allocated  map[*raceSession]struct{}
	closeGate  chan struct{}
}

// WithRacing creates a separately closed view without discovery, admission,
// credential loading or connection work. Existing Client operations are
// unchanged. Explicit pinned sequences cannot opt into multi-DC racing.
func (client *Client) WithRacing(options RaceOptions) (*RaceClient, error) {
	if client == nil {
		return nil, ErrClosed
	}
	if options.MaxCandidates == 0 {
		options.MaxCandidates = defaultRaceCandidates
	}
	if options.MaxConcurrentOperations == 0 {
		options.MaxConcurrentOperations = maxRaceOperations
	}
	if options.Mode > RacePooled || options.MaxCandidates < 1 || options.MaxCandidates > readrace.MaxAttempts ||
		options.MaxConcurrentOperations < 1 || options.MaxConcurrentOperations > maxRaceOperations {
		return nil, ErrInvalidRaceOptions
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return nil, ErrClosed
	}
	if client.options.Endpoint != nil {
		return nil, ErrPinnedOperation
	}
	ctx, cancel := context.WithCancel(client.lifecycle)
	racer := &RaceClient{
		parent: client, options: options, ctx: ctx, cancel: cancel,
		changed: make(chan struct{}), sessions: make(map[string]*raceSession), allocated: make(map[*raceSession]struct{}),
		closeGate: make(chan struct{}, 1),
	}
	if client.racers == nil {
		client.racers = make(map[*RaceClient]struct{})
	}
	client.racers[racer] = struct{}{}
	return racer, nil
}

// WithSingleUseRace creates a [RaceSingleUse] racing view, invokes fn(ctx,
// racer), and guarantees racer.Close using context.WithoutCancel(ctx) with a
// bounded cleanup timeout (ReadProfile().OperationTimeout) even if fn panics,
// joining any close error with fn's result. Passing a non-single-use Mode
// returns [ErrInvalidRaceOptions].
func (client *Client) WithSingleUseRace(
	ctx context.Context,
	options RaceOptions,
	fn func(context.Context, *RaceClient) error,
) error {
	if client == nil || ctx == nil || fn == nil {
		return errors.New("single-use race requires non-nil client, context, and callback")
	}
	if options.Mode != RaceSingleUse {
		return ErrInvalidRaceOptions
	}
	racer, err := client.WithRacing(options)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), racer.ReadProfile().OperationTimeout)
			defer cancel()
			_ = racer.Close(cleanupCtx)
		}
	}()
	runErr := fn(ctx, racer)
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), racer.ReadProfile().OperationTimeout)
	defer cancel()
	closed = true
	closeErr := racer.Close(cleanupCtx)
	return errors.Join(runErr, closeErr)
}

// ReadProfile reports the parent's read limits and paging policy.
func (racer *RaceClient) ReadProfile() ReadProfile {
	if racer == nil {
		return DefaultReadProfile()
	}
	return racer.parent.ReadProfile()
}

// Users returns user lookups that use racing.
func (racer *RaceClient) Users() *directory.Users { return directory.NewUsers(racer) }

// Groups returns group lookups that use racing.
func (racer *RaceClient) Groups() *directory.Groups { return directory.NewGroups(racer) }

// Search returns entries from the first complete candidate search.
func (racer *RaceClient) Search(ctx context.Context, request *ldap.SearchRequest) ([]Entry, error) {
	return racer.SearchWithOptions(ctx, request, SearchOptions{})
}

// SearchWithOptions applies the supplied search policy to each candidate.
func (racer *RaceClient) SearchWithOptions(ctx context.Context, request *ldap.SearchRequest, options SearchOptions) ([]Entry, error) {
	entries, _, err := racer.SearchWithProvenance(ctx, request, options)
	return entries, err
}

// SearchWithProvenance also reports the endpoint of the elected response.
func (racer *RaceClient) SearchWithProvenance(ctx context.Context, request *ldap.SearchRequest, options SearchOptions) ([]Entry, EndpointProvenance, error) {
	private, requestErr := searchRequest(request, options)
	if requestErr != nil {
		return nil, EndpointProvenance{}, requestErr
	}
	if _, err := ldap.CompileFilter(private.Filter); err != nil {
		return nil, EndpointProvenance{}, fmt.Errorf("compile LDAP search filter: %w", err)
	}
	result, err := racer.read(ctx, "ad_race_search", func(ctx context.Context, search *searcher, _ *raceSession) raceRead {
		entries, err := search.Search(ctx, private)
		return raceRead{entries: entries, err: err}
	})
	return result.entries, result.provenance, err
}

// FindUnique looks up exactly one entry on the first candidate with a complete response.
func (racer *RaceClient) FindUnique(ctx context.Context, selector directory.Selector, attributes []string) (*Entry, error) {
	return racer.findUnique(ctx, selector, attributes, SearchOptions{})
}

// FindUniqueWithProvenance also reports the endpoint of the elected response.
func (racer *RaceClient) FindUniqueWithProvenance(ctx context.Context, selector directory.Selector, attributes []string) (*Entry, EndpointProvenance, error) {
	return racer.findUniqueWithProvenance(ctx, selector, attributes, SearchOptions{})
}

// WithSearchOptions returns a borrowed racing view with the supplied per-search policy.
func (racer *RaceClient) WithSearchOptions(options SearchOptions) *SearchView {
	return &SearchView{client: racer, options: options}
}

// Close cancels operations immediately, joins all workers/leases/hooks and
// closes retained sessions. No borrowed parent, broker, locator or credentials
// are closed. A canceled Close leaves retirement in force; retry to finish it.
func (racer *RaceClient) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("AD racing cleanup context is nil")
	}
	if racer == nil {
		return nil
	}
	racer.mu.Lock()
	racer.closed = true
	racer.cancel()
	racer.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start AD race client close: %w", err)
	}
	select {
	case racer.closeGate <- struct{}{}:
		defer func() { <-racer.closeGate }()
	case <-ctx.Done():
		return fmt.Errorf("acquire AD race client close gate: %w", ctx.Err())
	}
	racer.mu.Lock()
	for racer.active != 0 {
		changed := racer.changed
		racer.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("drain AD race client operations: %w", ctx.Err())
		}
		racer.mu.Lock()
	}
	lanes := make([]*raceSession, 0, len(racer.allocated))
	for lane := range racer.allocated {
		lanes = append(lanes, lane)
	}
	racer.mu.Unlock()
	var result error
	for _, lane := range lanes {
		result = errors.Join(result, racer.release(ctx, lane, true))
	}
	if result == nil {
		racer.parent.mu.Lock()
		delete(racer.parent.racers, racer)
		racer.parent.mu.Unlock()
	}
	return result
}

func (racer *RaceClient) admitRead() error {
	racer.parent.mu.Lock()
	defer racer.parent.mu.Unlock()
	racer.mu.Lock()
	defer racer.mu.Unlock()
	if racer.parent.closed || racer.closed {
		return ErrClosed
	}
	if racer.active == racer.options.MaxConcurrentOperations {
		return ErrRaceCapacity
	}
	racer.active++
	racer.parent.active++
	return nil
}

func (racer *RaceClient) releaseReadSlot() {
	racer.mu.Lock()
	racer.active--
	if racer.closed {
		close(racer.changed)
		racer.changed = make(chan struct{})
	}
	racer.mu.Unlock()
	racer.parent.mu.Lock()
	racer.parent.active--
	if racer.parent.closed {
		close(racer.parent.changed)
		racer.parent.changed = make(chan struct{})
	}
	racer.parent.mu.Unlock()
}

func (racer *RaceClient) begin(ctx context.Context) (context.Context, func(error) error, error) {
	if ctx == nil {
		return nil, nil, errors.New("AD racing operation context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, errors.Join(err, context.Cause(ctx))
	}
	if err := racer.admitRead(); err != nil {
		return nil, nil, err
	}
	profile := racer.ReadProfile()
	ctx = ldapread.WithProfile(operationbudget.With(ctx, profile.OperationTimeout), profile)
	work, cancel := context.WithTimeout(ctx, profile.OperationTimeout)
	closed := make(chan struct{})
	stop := context.AfterFunc(racer.ctx, func() { defer close(closed); cancel() })
	var auth *operationAuthentication
	stopAuth := func() bool { return true }
	authDone := make(chan struct{})
	finish := func(err error) error {
		if auth != nil {
			auth.lease.Release()
		}
		if !stopAuth() {
			<-authDone
		}
		if !stop() {
			<-closed
		}
		err = racer.finishReadAuthentication(work, auth, err)
		// Release and retirement are synchronous and can overlap shutdown or
		// caller cancellation. Sample both sources before publishing the read.
		err = errors.Join(err, work.Err(), racer.ctx.Err())
		if callerErr := ctx.Err(); callerErr != nil {
			err = errors.Join(err, callerErr, context.Cause(ctx))
		}
		cancel()
		racer.releaseReadSlot()
		return err
	}
	var err error
	auth, _, err = racer.parent.acquireAuthentication(work)
	if err == nil && auth != nil {
		err = racer.parent.acceptAuthentication(auth)
	}
	if err != nil {
		return work, finish, err
	}
	if auth != nil {
		work = context.WithValue(work, authenticationKey{}, auth)
		stopAuth = context.AfterFunc(auth.validity, func() { defer close(authDone); cancel() })
	}
	return work, finish, nil
}

func (racer *RaceClient) finishReadAuthentication(ctx context.Context, auth *operationAuthentication, err error) error {
	if auth != nil {
		if authErr := auth.err(); authErr != nil {
			return errors.Join(err, authErr, racer.retireAuthentication(ctx, auth.identity))
		}
	}
	return err
}

type raceRead struct {
	entries    []Entry
	entry      *Entry
	provenance EndpointProvenance
	err        error
}

func (racer *RaceClient) findUnique(ctx context.Context, selector directory.Selector, attributes []string, options SearchOptions) (*Entry, error) {
	entry, _, err := racer.findUniqueWithProvenance(ctx, selector, attributes, options)
	return entry, err
}

func (racer *RaceClient) findUniqueWithProvenance(ctx context.Context, selector directory.Selector, attributes []string, options SearchOptions) (*Entry, EndpointProvenance, error) {
	result, err := racer.read(ctx, "ad_race_find_unique", func(ctx context.Context, search *searcher, lane *raceSession) raceRead {
		base := lane.base
		if base == "" {
			metadata, err := directory.RootDSE(ctx, search)
			if err != nil {
				return raceRead{err: err}
			}
			base, err = directory.SingleValue(metadata, schema.RootDSEDefaultNamingContext)
			if err != nil {
				return raceRead{err: err}
			}
			if _, err := ldap.ParseDN(base); err != nil {
				return raceRead{err: errors.Join(directory.ErrMalformed, err)}
			}
			lane.base = base
		}
		entry, err := directory.FindUnique(ctx, policySearcher{search: search, options: options}, base, selector, attributes)
		return raceRead{entry: entry, err: err}
	})
	return result.entry, result.provenance, err
}

//nolint:nonamedreturns // Ordered defers report the cleanup error and clear failed results before returning.
func (racer *RaceClient) read(ctx context.Context, stage string, read func(context.Context, *searcher, *raceSession) raceRead) (result raceRead, resultErr error) {
	if racer == nil {
		return raceRead{}, ErrClosed
	}
	if ctx == nil {
		return raceRead{}, errors.New("AD racing operation context is nil")
	}
	var finish func(error) error
	defer func() {
		if finish != nil {
			resultErr = finish(resultErr)
		}
		if resultErr != nil {
			result.entries, result.entry = nil, nil
		}
	}()
	ctx, observed := racer.parent.options.Hooks.StartOperation(ctx, stage)
	defer func() { observed(resultErr) }()
	var beginErr error
	ctx, finish, beginErr = racer.begin(ctx)
	if beginErr != nil {
		return raceRead{}, beginErr
	}
	started := time.Now()
	defer func() { racer.parent.options.Hooks.Completed(ctx, stage, started, resultErr) }()
	found, err := racer.parent.options.Locator.Locate(ctx, discovery.Request{Role: discovery.RoleLDAP})
	if err != nil {
		return raceRead{}, fmt.Errorf("locate LDAP race candidates: %w", err)
	}
	if reconcileErr := racer.reconcile(ctx, found); reconcileErr != nil {
		return raceRead{}, reconcileErr
	}
	leases := make([]*raceLease, 0, racer.options.MaxCandidates)
	defer func() {
		for _, lease := range leases {
			resultErr = errors.Join(resultErr, lease.release(ctx, racer, racer.options.Mode == RaceSingleUse))
		}
	}()
	if admissionErr := racer.admitLeases(ctx, found, &leases); admissionErr != nil {
		return raceRead{}, admissionErr
	}
	attempts := make([]func(context.Context) (raceRead, error), 0, len(leases))
	for _, lease := range leases {
		attempts = append(attempts, func(ctx context.Context) (raceRead, error) {
			return racer.attempt(ctx, lease, read)
		})
	}
	elected, err := readrace.Immediate(ctx, attempts, nil)
	if err != nil {
		return raceRead{}, fmt.Errorf("elect LDAP race response: %w", err)
	}
	return elected.Value, elected.Value.err
}

// admitLeases records each successful admission immediately so the caller's
// cleanup owns it even if a later admission fails or panics.
func (racer *RaceClient) admitLeases(ctx context.Context, found discovery.Result, leases *[]*raceLease) error {
	seen := make(map[string]bool)
	var admissionErrors []error
	for _, endpoint := range found.Candidates {
		key := raceEndpointKey(endpoint)
		if seen[key] {
			continue
		}
		seen[key] = true
		lane, err := racer.borrow(endpoint, found.Generation)
		switch {
		case errors.Is(err, ErrRaceCapacity):
			continue
		case err != nil:
			return err
		}
		lease := &raceLease{lane: lane, outcome: context.Canceled}
		token, err := racer.parent.options.Locator.BeginAttempt(lane.endpoint)
		if err != nil {
			cleanupErr := lease.release(ctx, racer, true)
			if errors.Is(err, discovery.ErrBackoff) && cleanupErr == nil {
				admissionErrors = append(admissionErrors, err)
				continue
			}
			return errors.Join(err, cleanupErr)
		}
		lease.token = &token
		*leases = append(*leases, lease)
		if len(*leases) == racer.options.MaxCandidates {
			break
		}
	}
	if len(*leases) == 0 {
		return errors.Join(append(admissionErrors, ErrRaceCapacity, readrace.ErrNoCandidates)...)
	}
	return nil
}

func raceEndpointKey(endpoint discovery.Endpoint) string {
	var key strings.Builder
	key.WriteString(endpoint.Address())
	for _, address := range endpoint.Addresses {
		key.WriteByte('|')
		key.WriteString(address.String())
	}
	return key.String()
}

func (racer *RaceClient) reconcile(ctx context.Context, found discovery.Result) error {
	// Fast-path RaceSingleUse (and cold RacePooled) when no pooled or allocated
	// lanes exist, avoiding per-search candidate map and strings.Builder allocations.
	racer.mu.Lock()
	if found.Generation < racer.generation {
		racer.mu.Unlock()
		return ErrRaceTopology
	}
	if len(racer.sessions) == 0 && len(racer.allocated) == 0 {
		racer.generation = found.Generation
		racer.mu.Unlock()
		return nil
	}
	racer.mu.Unlock()

	current := make(map[string]bool, len(found.Candidates))
	for _, endpoint := range found.Candidates {
		current[raceEndpointKey(endpoint)] = true
	}
	racer.mu.Lock()
	if found.Generation < racer.generation {
		racer.mu.Unlock()
		return ErrRaceTopology
	}
	racer.generation = found.Generation
	var closing []*raceSession
	for key, lane := range racer.sessions {
		if !current[key] {
			lane.retired = true
			delete(racer.sessions, key)
			if !lane.busy {
				lane.busy = true
				closing = append(closing, lane)
			}
		}
	}
	for lane := range racer.allocated {
		if lane.retired && !lane.busy {
			lane.busy = true
			closing = append(closing, lane)
		}
	}
	racer.mu.Unlock()
	var result error
	for _, lane := range closing {
		result = errors.Join(result, racer.release(ctx, lane, true))
	}
	return result
}

func (racer *RaceClient) borrow(endpoint discovery.Endpoint, generation uint64) (*raceSession, error) {
	racer.mu.Lock()
	defer racer.mu.Unlock()
	if racer.closed {
		return nil, ErrClosed
	}
	if generation < racer.generation {
		return nil, ErrRaceTopology
	}
	key := raceEndpointKey(endpoint)
	if racer.options.Mode == RacePooled {
		if lane := racer.sessions[key]; lane != nil {
			return lane.borrow(endpoint)
		}
		if len(racer.allocated) == racer.options.MaxCandidates {
			return nil, ErrRaceCapacity
		}
	}
	endpoint.Addresses = slices.Clone(endpoint.Addresses)
	lane := &raceSession{
		endpoint: endpoint, busy: true, base: racer.parent.options.BaseDN,
		provenance: EndpointProvenance{Source: EndpointDiscovered, Endpoint: Endpoint{Hostname: endpoint.FQDN, Port: endpoint.Port, Addresses: slices.Clone(endpoint.Addresses)}},
	}
	racer.allocated[lane] = struct{}{}
	if racer.options.Mode == RacePooled {
		racer.sessions[key] = lane
	}
	return lane, nil
}

// borrow claims an existing lane while the caller holds the racer lock.
func (lane *raceSession) borrow(endpoint discovery.Endpoint) (*raceSession, error) {
	if lane.busy {
		return nil, ErrRaceCapacity
	}
	lane.busy = true
	endpoint.Addresses = slices.Clone(endpoint.Addresses)
	lane.endpoint = endpoint
	return lane, nil
}

//nolint:nonamedreturns // Deferred attempt accounting reads the final error and attaches provenance on every exit.
func (racer *RaceClient) attempt(ctx context.Context, lease *raceLease, read func(context.Context, *searcher, *raceSession) raceRead) (result raceRead, resultErr error) {
	ctx, observed := racer.parent.options.Hooks.StartOperation(ctx, "ad_race_candidate")
	lease.ctx, lease.observed = ctx, observed
	lane := lease.lane
	defer func() {
		result.provenance = lane.provenance
		result.provenance.Endpoint.Addresses = slices.Clone(lane.provenance.Endpoint.Addresses)
		lease.discard = resultErr != nil
		lease.resultErr = resultErr
	}()
	if err := ctx.Err(); err != nil {
		return raceRead{}, fmt.Errorf("start LDAP race attempt: %w", err)
	}
	search := &searcher{}
	defer func() {
		lease.outcome = raceAttemptOutcome(search.err, resultErr)
	}()
	auth, _ := ctx.Value(authenticationKey{}).(*operationAuthentication)
	if lane.client != nil && auth != nil && lane.identity != auth.identity {
		if err := lane.client.Close(ctx); err != nil {
			return raceRead{}, fmt.Errorf("close retired race session: %w", err)
		}
		lane.client, lane.base = nil, racer.parent.options.BaseDN
	}
	if lane.client == nil {
		var err error
		connected := func(address, peer string) {
			lane.provenance.DialAddress, lane.provenance.Peer = address, peer
			lane.provenance.ConnectionID = racer.parent.connectionNumber()
		}
		options := racer.parent.ldapSessionOptions(lane.endpoint, nil, connected)
		lane.client, err = adldap.New(options)
		if err != nil {
			search.err = err
			return raceRead{}, fmt.Errorf("create race LDAP session: %w", err)
		}
		if auth != nil {
			lane.identity = auth.identity
		}
	}
	search.client = lane.client
	result = read(ctx, search, lane)
	if err := ctx.Err(); err != nil {
		return raceRead{}, fmt.Errorf("finish LDAP race attempt: %w", err)
	}
	// Directory-level absence/ambiguity after successful protocol work is a
	// complete response, not a reason to hunt for a different replica's answer.
	if result.err != nil && !errors.Is(result.err, directory.ErrNotFound) && !errors.Is(result.err, directory.ErrAmbiguous) &&
		!ldap.IsErrorWithCode(result.err, ldap.LDAPResultNoSuchObject) {
		return result, result.err
	}
	return result, nil
}

func raceAttemptOutcome(searchErr, resultErr error) error {
	outcome := errors.Join(searchErr, resultErr)
	if ldap.IsErrorWithCode(outcome, ldap.LDAPResultBusy) || ldap.IsErrorWithCode(outcome, ldap.LDAPResultUnavailable) {
		outcome = errors.Join(outcome, &net.DNSError{Err: "LDAP service unavailable", IsTemporary: true})
	}
	return outcome
}

func (racer *RaceClient) release(ctx context.Context, lane *raceSession, discard bool) error {
	racer.mu.Lock()
	if !discard && !lane.retired && !racer.closed {
		// Reconciliation must either see this lane idle or leave its cleanup
		// to the releasing operation. Decide and publish idleness together.
		lane.busy = false
		racer.mu.Unlock()
		return nil
	}
	lane.retired = true
	key := raceEndpointKey(lane.endpoint)
	if racer.sessions[key] == lane {
		delete(racer.sessions, key)
	}
	racer.mu.Unlock()
	var result error
	if lane.client != nil {
		if err := lane.client.Close(ctx); err != nil {
			result = fmt.Errorf("close race LDAP session: %w", err)
		}
	}
	racer.mu.Lock()
	defer racer.mu.Unlock()
	lane.busy = false
	if result == nil {
		delete(racer.allocated, lane)
	}
	return result
}

func (racer *RaceClient) retireAuthentication(ctx context.Context, identity AuthenticationIdentity) error {
	racer.mu.Lock()
	var lanes []*raceSession
	for lane := range racer.allocated {
		if !lane.busy && lane.identity == identity {
			lane.busy = true
			lane.retired = true
			lanes = append(lanes, lane)
		}
	}
	racer.mu.Unlock()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), racer.ReadProfile().OperationTimeout)
	defer cancel()
	var result error
	for _, lane := range lanes {
		result = errors.Join(result, racer.release(cleanup, lane, true))
	}
	return result
}

var (
	_ directory.Searcher     = (*RaceClient)(nil)
	_ directory.UniqueFinder = (*RaceClient)(nil)
)
