// Package adclient optionally composes AD discovery, credentials and protected
// directory reads. It neither provisions credentials nor integrates the host.
package adclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	dnsdiscovery "github.com/otuschhoff/adbind/ad/discovery/addns"
	"github.com/otuschhoff/adbind/ad/internal/endpointdial"
	"github.com/otuschhoff/adbind/ad/internal/krbidentity"
	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	"github.com/otuschhoff/adbind/ad/internal/ldaptransport"
	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/kerberos"
	kdcdiscovery "github.com/otuschhoff/adbind/ad/kerberos/discovery"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/ldap/gssapi"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

var (
	// ErrClosed indicates that the client no longer accepts operations.
	ErrClosed = errors.New("AD client closed")
	// ErrTrustRequired indicates that TLS protection was requested without Trust roots.
	ErrTrustRequired = adldap.ErrTrustRequired

	errNilOperationContext = errors.New("AD operation context is nil")
)

const (
	ldapDialTimeout   = 2 * time.Second
	protectionTLS     = "tls"
	protectionGSSSeal = "gss_seal"
)

type (
	// Trust is a snapshot of the trust roots used for LDAP TLS.
	Trust = adldap.Trust
	// TrustPolicy selects the trust roots for LDAP TLS.
	TrustPolicy = adldap.TrustPolicy
	// DiscoveryOptions configures service discovery for AD clients.
	DiscoveryOptions = discovery.Options
	// Entry is an LDAP search result.
	Entry = adldap.Entry
)

// NewTrust loads a trust snapshot explicitly, outside client construction.
func NewTrust(policy TrustPolicy) (*Trust, error) {
	trust, err := adldap.NewTrust(policy)
	if err != nil {
		return nil, fmt.Errorf("create AD trust: %w", err)
	}
	return trust, nil
}

// NewTrustFromPEM builds a trust snapshot using the supplied PEM data.
func NewTrustFromPEM(policy TrustPolicy, body []byte) (*Trust, error) {
	trust, err := adldap.NewTrustFromPEM(policy, body)
	if err != nil {
		return nil, fmt.Errorf("create AD trust from PEM: %w", err)
	}
	return trust, nil
}

// Options borrows Locator, Credentials or Authentication, Trust, DialContext and Hooks. The
// client owns only its LDAP sessions. An empty BaseDN uses verified RootDSE,
// never a naming context guessed from a DNS name or realm.
// Set exactly one of Credentials or Authentication. Broker authentication
// requires Realm; Principal optionally constrains the exact case-sensitive
// principal (realm matching is case-insensitive). Credential-owner constraints
// remain configured on that owner, not Principal.
// Endpoint selects an explicit pinned sequence instead of discovery routing.
// Locator is then optional and used only for read-only inventory; Refresh is
// unsupported. Resolver is only for an Endpoint with no explicit addresses.
type Options struct {
	Locator        *discovery.Locator
	Endpoint       *Endpoint
	Resolver       HostResolver
	Credentials    *kerberos.Credentials
	Authentication Authenticator
	Principal      string
	Realm, BaseDN  string
	Trust          *Trust
	Protection     string
	// DialContext receives only selected numeric IP:port addresses for LDAP.
	// Implementations must honor cancellation and return promptly from Close.
	DialContext func(context.Context, string, string) (net.Conn, error)
	Hooks       observe.Hooks
	ReadProfile ReadProfile
	// EnableMutations requires Endpoint and Authentication; it never enables
	// discovery routing, credential fallback or replay for writes.
	EnableMutations bool
	// ClientCertificate optionally presents an X.509 client certificate during
	// TLS handshakes. When combined with ExternalBind, authenticates LDAP
	// sessions via LDAPS SASL EXTERNAL bind without Kerberos credentials.
	ClientCertificate *tls.Certificate
	// ExternalBind selects direct LDAPS SASL EXTERNAL bind using
	// ClientCertificate instead of Kerberos Credentials or Authentication.
	ExternalBind bool
}

// KeytabOptions creates and owns its locator and credential owner. DNS must
// be explicit in Discovery; construction performs no file/network I/O.
type KeytabOptions struct {
	Discovery                        DiscoveryOptions
	Realm, Principal, Keytab, BaseDN string
	Trust                            *Trust
	Protection                       string
	DialContext                      func(context.Context, string, string) (net.Conn, error)
	Hooks                            observe.Hooks
	PrincipalSelector                kerberos.PrincipalSelector
	PrincipalMethods                 []kerberos.PrincipalMethod
	ReadProfile                      ReadProfile
}

// Client coordinates authenticated directory operations and owns its LDAP sessions.
type Client struct {
	options          Options
	binder           adldap.Binder
	dns              *addns.Client
	discoveryDNS     *dnsdiscovery.Resolver
	owned            bool
	mu               sync.Mutex
	closed           bool
	active           int
	changed          chan struct{}
	lifecycle        context.Context
	cancel           context.CancelFunc
	gate             chan struct{}
	session          *adldap.Client
	endpoint         discovery.Endpoint
	base             string
	lastIdentity     AuthenticationIdentity
	lastValidity     context.Context
	sessionIdentity  AuthenticationIdentity
	pinnedAddresses  []netip.Addr
	pinnedFailure    error
	dialAddress      string
	peer             string
	connectionID     ConnectionID
	nextConnectionID ConnectionID
	racers           map[*RaceClient]struct{}
}

// New constructs a client that borrows its routing and authentication owners.
func New(options Options) (*Client, error) {
	if err := normalizeClientOptions(&options); err != nil {
		return nil, err
	}
	var binder adldap.Binder
	switch {
	case options.ExternalBind:
		// Direct LDAPS SASL EXTERNAL bind uses ClientCertificate without a GSSAPI binder.
	case options.Authentication == nil:
		credentialsBinder, err := newCredentialsBinder(&options)
		if err != nil {
			return nil, err
		}
		binder = credentialsBinder
	default:
		brokerBinder, err := normalizeBrokerIdentity(&options)
		if err != nil {
			return nil, err
		}
		binder = brokerBinder
	}
	if options.Protection == "" {
		options.Protection = protectionGSSSeal
	}
	if policyErr := ldaptransport.ValidatePolicy(ldaptransport.Policy{Protection: options.Protection}); policyErr != nil {
		return nil, fmt.Errorf("validate AD client transport policy: %w", policyErr)
	}
	if options.Protection == protectionTLS && options.Trust == nil {
		return nil, ErrTrustRequired
	}
	if err := validateClientCertificateOptions(&options); err != nil {
		return nil, err
	}
	if options.Hooks.Component() == "" {
		options.Hooks = options.Hooks.WithComponent("adclient")
	}
	lifecycle, cancel := context.WithCancel(context.Background())
	return &Client{options: options, binder: binder, changed: make(chan struct{}), lifecycle: lifecycle, cancel: cancel, gate: make(chan struct{}, 1)}, nil
}

func validateClientCertificateOptions(options *Options) error {
	if options.ClientCertificate != nil {
		if options.Protection != protectionTLS {
			return errors.New("AD client certificate requires tls protection")
		}
		cloned, err := adtls.CloneClientCertificate(options.ClientCertificate)
		if err != nil {
			return fmt.Errorf("prepare AD client certificate: %w", err)
		}
		if err := adtls.ValidateClientCertificate(cloned, adtls.ClientCertTLS, time.Time{}); err != nil {
			return fmt.Errorf("validate AD client certificate: %w", err)
		}
		options.ClientCertificate = cloned
	}
	if options.ExternalBind {
		if options.Protection != protectionTLS {
			return errors.New("AD SASL EXTERNAL bind requires tls protection")
		}
		if options.ClientCertificate == nil {
			return errors.New("AD SASL EXTERNAL bind requires ClientCertificate")
		}
	}
	return nil
}

func normalizeClientOptions(options *Options) error {
	profile, err := adldap.ValidateReadProfile(options.ReadProfile)
	if err != nil {
		return fmt.Errorf("validate AD client read profile: %w", err)
	}
	options.ReadProfile = profile
	if err := validateClientAuthAndRouting(options); err != nil {
		return err
	}
	if options.Endpoint != nil {
		endpoint, endpointErr := normalizeEndpoint(*options.Endpoint, options.Resolver)
		if endpointErr != nil {
			return endpointErr
		}
		options.Endpoint = &endpoint
	} else if options.Resolver != nil {
		return fmt.Errorf("%w: HostResolver requires an explicit endpoint", ErrInvalidEndpoint)
	}
	if options.BaseDN != "" {
		if _, dnErr := ldap.ParseDN(options.BaseDN); dnErr != nil {
			return fmt.Errorf("invalid directory base: %w", dnErr)
		}
	}
	return nil
}

func validateClientAuthAndRouting(options *Options) error {
	if options.EnableMutations && (options.Endpoint == nil || options.Authentication == nil) {
		return errors.New("AD mutations require an explicit endpoint and authentication broker")
	}
	if options.Locator == nil && options.Endpoint == nil {
		return errors.New("explicit locator or endpoint and exactly one credential owner or authentication broker required")
	}
	if options.ExternalBind {
		if options.Credentials != nil || options.Authentication != nil {
			return errors.New("SASL EXTERNAL bind cannot be combined with Credentials or Authentication")
		}
		return nil
	}
	if (options.Credentials == nil) == (options.Authentication == nil) {
		return errors.New("explicit locator or endpoint and exactly one credential owner or authentication broker required")
	}
	return nil
}

func newCredentialsBinder(options *Options) (*gssapi.Binder, error) {
	if options.Principal != "" {
		return nil, errors.New("configure principal constraints on the credential owner, not Options.Principal")
	}
	binder, err := gssapi.New(options.Credentials, options.Realm)
	if err != nil {
		return nil, fmt.Errorf("create GSSAPI binder: %w", err)
	}
	return binder, nil
}

func normalizeBrokerIdentity(options *Options) (operationBinder, error) {
	principal, realm, identityErr := krbidentity.Normalize(options.Principal, options.Realm)
	if identityErr != nil || options.Realm == "" || realm == "" {
		return operationBinder{}, errors.Join(errors.New("broker authentication requires an explicit valid realm and optional principal"), identityErr)
	}
	options.Realm = realm
	if principal != "" {
		options.Principal = principal + "@" + realm
	}
	return operationBinder{realm: realm}, nil
}

// NewKeytab constructs a client that owns a locator and keytab credentials without I/O.
func NewKeytab(options KeytabOptions) (*Client, error) {
	profile, err := adldap.ValidateReadProfile(options.ReadProfile)
	if err != nil {
		return nil, fmt.Errorf("validate keytab client read profile: %w", err)
	}
	options.ReadProfile = profile
	options.Discovery.Hooks = options.Discovery.Hooks.InheritLogger(options.Hooks, "discovery").WithDiagnostics(options.Hooks)
	locator, err := discovery.New(options.Discovery)
	if err != nil {
		return nil, fmt.Errorf("create AD discovery locator: %w", err)
	}
	kerbHooks := options.Hooks.WithComponent("kerberos")
	provider, err := kdcdiscovery.New(locator, options.Realm, kerbHooks)
	if err != nil {
		return nil, errors.Join(err, locator.Close(context.Background()))
	}
	credentials, err := kerberos.New(kerberos.Options{
		Source: kerberos.SourceKeytab, Keytab: options.Keytab,
		Principal: options.Principal, PrincipalSelector: options.PrincipalSelector, PrincipalMethods: options.PrincipalMethods,
		Realm: options.Realm, KDCProvider: provider, Hooks: kerbHooks,
	})
	if err != nil {
		return nil, errors.Join(err, locator.Close(context.Background()))
	}
	client, err := New(Options{
		Locator: locator, Credentials: credentials, Realm: options.Realm, BaseDN: options.BaseDN,
		Trust: options.Trust, Protection: options.Protection, DialContext: options.DialContext, Hooks: options.Hooks, ReadProfile: options.ReadProfile,
	})
	if err != nil {
		return nil, errors.Join(err, credentials.Close(context.Background()), locator.Close(context.Background()))
	}
	client.owned = true
	return client, nil
}

// FindUnique performs one complete authenticated read with no automatic replay.
// Directory absence/ambiguity is not attributed as a transport failure. Each
// call consults current discovery; no referrals or other domains are inferred.
func (client *Client) FindUnique(ctx context.Context, selector directory.Selector, attributes []string) (*adldap.Entry, error) {
	return client.findUnique(ctx, selector, attributes, SearchOptions{})
}

// FindUniqueWithProvenance returns a complete unique read and its own routing
// receipt, not a racy last-operation snapshot. The receipt may disclose topology.
func (client *Client) FindUniqueWithProvenance(ctx context.Context, selector directory.Selector, attributes []string) (*Entry, EndpointProvenance, error) {
	return client.findUniqueWithProvenance(ctx, selector, attributes, SearchOptions{})
}

// Search performs a complete, bounded, authenticated LDAP search without
// replaying failed reads. The caller supplies the exact base, filter, scope,
// attributes and non-paging controls; paging is owned by the bounded engine.
// An empty base remains RootDSE, not the default base.
// Requests must not be mutated concurrently. Results are owned snapshots.
func (client *Client) Search(ctx context.Context, request *ldap.SearchRequest) ([]adldap.Entry, error) {
	return client.SearchWithOptions(ctx, request, SearchOptions{})
}

// SearchWithOptions applies a copied policy to this operation only. It never
// replays a failed search without its critical controls.
func (client *Client) SearchWithOptions(ctx context.Context, request *ldap.SearchRequest, options SearchOptions) ([]adldap.Entry, error) {
	entries, _, resultErr := client.SearchWithProvenance(ctx, request, options)
	return entries, resultErr
}

// SearchWithProvenance returns a complete read and per-operation target/socket
// evidence. A receipt on error never authorizes partial data or proves a DC's
// physical identity. Existing Search/WithSearchOptions behavior is unchanged.
func (client *Client) SearchWithProvenance(ctx context.Context, request *ldap.SearchRequest, options SearchOptions) ([]Entry, EndpointProvenance, error) {
	var entries []Entry
	result := client.initialReadResult()
	resultErr := client.runRead(ctx, "ad_search", func(ctx context.Context) error {
		private, err := searchRequest(request, options)
		if err != nil {
			return err
		}
		return client.read(ctx, false, &result, func(search *searcher, _ string) (*adldap.Entry, error) {
			var searchErr error
			entries, searchErr = search.Search(ctx, private)
			return nil, searchErr
		})
	})
	if resultErr != nil {
		entries = nil
	}
	return entries, result.provenance, resultErr
}

// Close stops admission and joins queries/hooks, then closes owned sessions,
// credentials, discovery and AD-aware DNS in that order. Borrowed owners remain open.
// A canceled cleanup still stops work; a later Close can finish the drain.
func (client *Client) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("AD cleanup context is nil")
	}
	if client == nil {
		return nil
	}
	client.mu.Lock()
	client.closed = true
	client.cancel()
	client.mu.Unlock()
	for {
		client.mu.Lock()
		active, changed := client.active, client.changed
		client.mu.Unlock()
		if active == 0 {
			break
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("drain AD client operations: %w", ctx.Err())
		}
	}
	select {
	case client.gate <- struct{}{}:
		defer func() { <-client.gate }()
	case <-ctx.Done():
		return fmt.Errorf("acquire AD client close gate: %w", ctx.Err())
	}
	client.mu.Lock()
	racers := make([]*RaceClient, 0, len(client.racers))
	for racer := range client.racers {
		racers = append(racers, racer)
	}
	client.mu.Unlock()
	for _, racer := range racers {
		if err := racer.Close(ctx); err != nil {
			return err
		}
	}
	var result error
	if client.session != nil {
		result = client.session.Close(ctx)
	}
	return errors.Join(result, client.closeOwned(ctx))
}

func (client *Client) closeOwned(ctx context.Context) error {
	var result error
	if client.owned {
		if client.options.Credentials != nil {
			result = errors.Join(result, client.options.Credentials.Close(ctx))
		}
		if client.options.Locator != nil {
			result = errors.Join(result, client.options.Locator.Close(ctx))
		}
	}
	if client.discoveryDNS != nil {
		result = errors.Join(result, client.discoveryDNS.Close(ctx))
	}
	if client.dns != nil {
		result = errors.Join(result, client.dns.Close(ctx))
	}
	return result
}

func (client *Client) begin(ctx context.Context) (context.Context, func(error) error, error) {
	if client == nil {
		return nil, nil, ErrClosed
	}
	if ctx == nil {
		return nil, nil, errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("start AD operation: %w", err)
	}
	client.mu.Lock()
	if client.closed {
		client.mu.Unlock()
		return nil, nil, ErrClosed
	}
	client.active++
	client.mu.Unlock()
	ctx = ldapread.WithProfile(operationbudget.With(ctx, client.options.ReadProfile.OperationTimeout), client.options.ReadProfile)
	work, cancel := context.WithTimeout(ctx, client.options.ReadProfile.OperationTimeout)
	stop := cancelOnDone(client.lifecycle, cancel)
	finish := func() {
		stop()
		cancel()
		client.mu.Lock()
		client.active--
		if client.closed {
			close(client.changed)
			client.changed = make(chan struct{})
		}
		client.mu.Unlock()
	}
	select {
	case client.gate <- struct{}{}:
	case <-work.Done():
		err := work.Err()
		finish()
		return nil, nil, fmt.Errorf("acquire AD client admission: %w", err)
	}
	release := func() {
		<-client.gate
		finish()
	}
	work, complete, err := client.prepareOperation(work, cancel)
	if err != nil {
		release()
		return nil, nil, err
	}
	return work, func(resultErr error) error {
		resultErr = complete(resultErr)
		release()
		return resultErr
	}, nil
}

// cancelOnDone returns a stop function that waits for cancellation already in progress.
func cancelOnDone(ctx context.Context, cancel context.CancelFunc) func() {
	canceled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(canceled); cancel() })
	return func() {
		if !stop() {
			<-canceled
		}
	}
}

func (client *Client) prepareOperation(work context.Context, cancel context.CancelFunc) (context.Context, func(error) error, error) {
	if err := errors.Join(work.Err(), client.lifecycle.Err()); err != nil {
		return nil, nil, err
	}
	if client.pinnedFailure != nil {
		return nil, nil, client.pinnedFailure
	}
	if endpoint, ok := client.PinnedEndpoint(); ok {
		work = context.WithValue(work, endpointKey{}, endpoint)
	}
	auth, hasAuth, err := client.acquireAuthentication(work)
	if err == nil && hasAuth && auth != nil {
		err = client.acceptAuthentication(auth)
	}
	if err != nil {
		err = errors.Join(err, work.Err(), client.lifecycle.Err(), client.dropSession(work))
		if auth != nil {
			auth.lease.Release()
		}
		return nil, nil, err
	}
	if auth == nil {
		return work, func(resultErr error) error { return client.finishOperation(work, nil, resultErr) }, nil
	}
	work = context.WithValue(work, authenticationKey{}, auth)
	stopAuth := cancelOnDone(auth.validity, cancel)
	if client.session != nil && client.sessionIdentity != auth.identity {
		if dropErr := client.dropSession(work); dropErr != nil {
			stopAuth()
			auth.lease.Release()
			return nil, nil, dropErr
		}
	}
	return work, func(resultErr error) error {
		stopAuth()
		return client.finishOperation(work, auth, resultErr)
	}, nil
}

func (client *Client) finishOperation(work context.Context, auth *operationAuthentication, resultErr error) error {
	if auth != nil {
		auth.lease.Release()
		resultErr = errors.Join(resultErr, auth.err())
	}
	resultErr = errors.Join(resultErr, work.Err(), client.lifecycle.Err())
	if work.Err() != nil || auth != nil && auth.err() != nil || client.lifecycle.Err() != nil {
		resultErr = errors.Join(resultErr, client.dropSession(work))
		mutation, _ := work.Value(mutationKey{}).(bool)
		if client.options.Endpoint != nil && (client.options.ReadProfile.KeepPermissionRejectedSession || mutation) && client.connectionID != 0 {
			client.pinnedFailure = errors.Join(ErrPinnedFailed, resultErr)
			resultErr = client.pinnedFailure
		}
	}
	if client.pinnedFailure != nil {
		// Later terminal returns must retain final authorization/cleanup causes.
		client.pinnedFailure = resultErr
	}
	return resultErr
}

type searcher struct {
	client *adldap.Client
	err    error
}

func (search *searcher) Search(ctx context.Context, request *ldap.SearchRequest) ([]adldap.Entry, error) {
	rows, err := search.client.Search(ctx, request)
	search.err = errors.Join(search.err, err)
	if err != nil {
		return rows, fmt.Errorf("execute LDAP search: %w", err)
	}
	return rows, nil
}

func (client *Client) findUnique(ctx context.Context, selector directory.Selector, attributes []string, options SearchOptions) (*adldap.Entry, error) {
	entry, _, resultErr := client.findUniqueWithProvenance(ctx, selector, attributes, options)
	return entry, resultErr
}

func (client *Client) findUniqueWithProvenance(ctx context.Context, selector directory.Selector, attributes []string, options SearchOptions) (*adldap.Entry, EndpointProvenance, error) {
	result := client.initialReadResult()
	resultErr := client.runRead(ctx, "ad_find_unique", func(ctx context.Context) error {
		return client.read(ctx, true, &result, func(search *searcher, base string) (*adldap.Entry, error) {
			return directory.FindUnique(ctx, policySearcher{search: search, options: options}, base, selector, attributes)
		})
	})
	if resultErr != nil {
		result.entry = nil
	}
	return result.entry, result.provenance, resultErr
}

func (client *Client) runRead(ctx context.Context, name string, operation func(context.Context) error) (resultErr error) {
	if client == nil {
		return ErrClosed
	}
	if ctx == nil {
		return errNilOperationContext
	}
	var finish func(error) error
	// Report the operation result to both hooks before releasing admission.
	defer func() {
		if finish != nil {
			resultErr = finish(resultErr)
		}
	}()
	ctx, observed := client.options.Hooks.StartOperation(ctx, name)
	defer func() { observed(resultErr) }()
	var err error
	ctx, finish, err = client.begin(ctx)
	if err != nil {
		return err
	}
	started := time.Now()
	defer func() { client.options.Hooks.Completed(ctx, name, started, resultErr) }()
	return operation(ctx)
}

type readResult struct {
	entry      *adldap.Entry
	provenance EndpointProvenance
}

func (client *Client) initialReadResult() readResult {
	var result readResult
	if endpoint, ok := client.PinnedEndpoint(); ok {
		result.provenance = EndpointProvenance{Source: EndpointExplicit, Endpoint: endpoint}
	}
	return result
}

func (client *Client) readCandidate(ctx context.Context) (discovery.Endpoint, discovery.Attempt, error) {
	if client.options.Endpoint != nil {
		selected, err := client.pinnedCandidate(ctx)
		return selected, discovery.Attempt{}, err
	}
	found, err := client.options.Locator.Locate(ctx, discovery.Request{Role: discovery.RoleLDAP})
	if err != nil {
		return discovery.Endpoint{}, discovery.Attempt{}, fmt.Errorf("locate LDAP candidate: %w", err)
	}
	var failures []error
	for _, candidate := range found.Candidates {
		token, attemptErr := client.options.Locator.BeginAttempt(candidate)
		if errors.Is(attemptErr, discovery.ErrBackoff) {
			failures = append(failures, attemptErr)
			continue
		}
		if attemptErr != nil {
			return discovery.Endpoint{}, discovery.Attempt{}, fmt.Errorf("begin LDAP candidate attempt: %w", attemptErr)
		}
		return candidate, token, nil
	}
	return discovery.Endpoint{}, discovery.Attempt{}, errors.Join(append(failures, discovery.ErrBackoff)...)
}

func (client *Client) recordReadOutcome(attempt discovery.Attempt, outcome error) error {
	if client.options.Endpoint != nil {
		keepSession := client.options.ReadProfile.KeepPermissionRejectedSession
		if outcome == nil || keepSession && errors.Is(outcome, ldapread.ErrPermissionRejected) {
			return nil
		}
		client.pinnedFailure = errors.Join(ErrPinnedFailed, outcome)
		return client.pinnedFailure
	}
	if ldap.IsErrorWithCode(outcome, ldap.LDAPResultBusy) || ldap.IsErrorWithCode(outcome, ldap.LDAPResultUnavailable) {
		outcome = errors.Join(outcome, &net.DNSError{Err: "LDAP service unavailable", IsTemporary: true})
	}
	if err := client.options.Locator.FinishAttempt(attempt, outcome); err != nil {
		return fmt.Errorf("finish LDAP candidate attempt: %w", err)
	}
	return nil
}

func (client *Client) read(ctx context.Context, defaultBase bool, result *readResult, operation func(*searcher, string) (*adldap.Entry, error)) (resultErr error) {
	selected, attempt, err := client.readCandidate(ctx)
	if err != nil {
		return err
	}
	search := &searcher{}
	defer func() {
		result.provenance = client.provenance(selected)
		if finishErr := client.recordReadOutcome(attempt, search.err); finishErr != nil {
			if client.options.Endpoint == nil {
				result.entry = nil
			}
			resultErr = errors.Join(resultErr, finishErr)
		}
	}()
	if sessionErr := client.selectSession(ctx, selected); sessionErr != nil {
		search.err = sessionErr
		return sessionErr
	}
	search.client = client.session
	base := client.base
	if defaultBase && base == "" {
		var baseErr error
		base, baseErr = readDefaultBase(ctx, search)
		if baseErr != nil {
			return baseErr
		}
		client.base = base
	}
	result.entry, resultErr = operation(search, base)
	return resultErr
}

func readDefaultBase(ctx context.Context, search *searcher) (string, error) {
	metadata, err := directory.RootDSE(ctx, search)
	if err != nil {
		return "", fmt.Errorf("read directory root DSE: %w", err)
	}
	base, err := directory.SingleValue(metadata, schema.RootDSEDefaultNamingContext)
	if err != nil {
		return "", fmt.Errorf("read default naming context: %w", err)
	}
	if _, parseErr := ldap.ParseDN(base); parseErr != nil {
		return "", errors.Join(directory.ErrMalformed, parseErr)
	}
	return base, nil
}

func (client *Client) selectSession(ctx context.Context, endpoint discovery.Endpoint) error {
	if client.session != nil && client.endpoint.Address() == endpoint.Address() && slices.Equal(client.endpoint.Addresses, endpoint.Addresses) {
		return nil
	}
	if client.session != nil {
		err := client.session.Close(ctx)
		client.session, client.base = nil, ""
		if err != nil {
			return fmt.Errorf("close previous LDAP session: %w", err)
		}
	}
	var singleUse *bool
	if client.options.Endpoint != nil {
		singleUse = new(bool)
	}
	client.dialAddress, client.peer, client.connectionID = "", "", 0
	connected := func(address, peer string) {
		client.dialAddress, client.peer = address, peer
		client.connectionID = client.connectionNumber()
		if client.options.Endpoint != nil {
			target, _ := netip.ParseAddrPort(address)
			client.pinnedAddresses = []netip.Addr{target.Addr()}
			client.endpoint.Addresses = slices.Clone(client.pinnedAddresses)
		}
	}
	options := client.ldapSessionOptions(endpoint, singleUse, connected)
	// Racing lanes never inherit mutation enablement.
	options.EnableMutations = client.options.EnableMutations
	session, err := adldap.New(options)
	if err != nil {
		return fmt.Errorf("create LDAP session: %w", err)
	}
	client.session, client.endpoint, client.base = session, endpoint, client.options.BaseDN
	if auth, _ := ctx.Value(authenticationKey{}).(*operationAuthentication); auth != nil {
		client.sessionIdentity = auth.identity
	}
	return nil
}

func (client *Client) connectionNumber() ConnectionID {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.nextConnectionID++
	return client.nextConnectionID
}

func (client *Client) dropSession(ctx context.Context) error {
	session := client.session
	client.session, client.base = nil, ""
	client.sessionIdentity = AuthenticationIdentity{}
	if session != nil {
		if err := session.Close(ctx); err != nil {
			return fmt.Errorf("close LDAP session: %w", err)
		}
	}
	return nil
}

type addressDialer struct {
	addresses []string
	dial      func(context.Context, string, string) (net.Conn, error)
	connected func(string, string)
	singleUse *bool
}

func (dialer addressDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return dialer.dialConnection(ctx, network, observe.Hooks{})
}

func (dialer addressDialer) DialObserved(ctx context.Context, network, _ string, hooks observe.Hooks) (net.Conn, error) {
	return dialer.dialConnection(ctx, network, hooks)
}

func (dialer addressDialer) dialConnection(ctx context.Context, network string, hooks observe.Hooks) (net.Conn, error) {
	if dialer.singleUse != nil && *dialer.singleUse {
		return nil, ErrPinnedFailed
	}
	dial := dialer.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	connection, err := endpointdial.DialObserved(ctx, network, dialer.addresses, ldapDialTimeout,
		func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := dial(ctx, network, address)
			if connection != nil {
				connection = &endpointConnection{Conn: connection, address: address}
			}
			return connection, err
		}, hooks, "ldap")
	if err != nil {
		return connection, fmt.Errorf("dial LDAP endpoint: %w", err)
	}
	if dialer.connected == nil {
		return connection, nil
	}
	if dialer.singleUse != nil {
		*dialer.singleUse = true
	}
	target, ok := connection.(*endpointConnection)
	if !ok {
		if connection != nil {
			_ = connection.Close()
		}
		return nil, errors.New("endpoint dial did not return the connection wrapped by its callback")
	}
	peer := ""
	if target.RemoteAddr() != nil {
		peer = target.RemoteAddr().String()
	}
	dialer.connected(target.address, peer)
	return connection, nil
}
