// Package adclient optionally composes AD discovery, credentials and protected
// directory reads. It neither provisions credentials nor integrates the host.
package adclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/ad/addns"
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
)

var ErrClosed = errors.New("AD client closed")

const ldapDialTimeout = 2 * time.Second

type Trust = adldap.Trust
type TrustPolicy = adldap.TrustPolicy
type DiscoveryOptions = discovery.Options
type Entry = adldap.Entry

// Trust loading is explicit I/O, never part of client construction.
func NewTrust(policy TrustPolicy) (*Trust, error) { return adldap.NewTrust(policy) }
func NewTrustFromPEM(policy TrustPolicy, body []byte) (*Trust, error) {
	return adldap.NewTrustFromPEM(policy, body)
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

func New(options Options) (*Client, error) {
	profile, err := adldap.ValidateReadProfile(options.ReadProfile)
	if err != nil {
		return nil, err
	}
	options.ReadProfile = profile
	if options.EnableMutations && (options.Endpoint == nil || options.Authentication == nil) {
		return nil, fmt.Errorf("AD mutations require an explicit endpoint and authentication broker")
	}
	if (options.Locator == nil && options.Endpoint == nil) || (options.Credentials == nil) == (options.Authentication == nil) {
		return nil, fmt.Errorf("explicit locator or endpoint and exactly one credential owner or authentication broker required")
	}
	if options.Endpoint != nil {
		endpoint, err := normalizeEndpoint(*options.Endpoint, options.Resolver)
		if err != nil {
			return nil, err
		}
		options.Endpoint = &endpoint
	} else if options.Resolver != nil {
		return nil, fmt.Errorf("%w: HostResolver requires an explicit endpoint", ErrInvalidEndpoint)
	}
	if options.BaseDN != "" {
		if _, err := ldap.ParseDN(options.BaseDN); err != nil {
			return nil, fmt.Errorf("invalid directory base: %w", err)
		}
	}
	var binder adldap.Binder
	err = nil
	if options.Authentication != nil {
		principal, realm, identityErr := krbidentity.Normalize(options.Principal, options.Realm)
		if identityErr != nil || options.Realm == "" || realm == "" {
			return nil, errors.Join(fmt.Errorf("broker authentication requires an explicit valid realm and optional principal"), identityErr)
		}
		options.Realm = realm
		if principal != "" {
			options.Principal = principal + "@" + realm
		}
		binder = operationBinder{realm: realm}
	} else {
		if options.Principal != "" {
			return nil, fmt.Errorf("configure principal constraints on the credential owner, not Options.Principal")
		}
		binder, err = gssapi.New(options.Credentials, options.Realm)
	}
	if err != nil {
		return nil, err
	}
	if options.Protection == "" {
		options.Protection = "tls"
	}
	if err := ldaptransport.ValidatePolicy(ldaptransport.Policy{Protection: options.Protection}); err != nil {
		return nil, err
	}
	if options.Protection == "tls" && options.Trust == nil {
		return nil, fmt.Errorf("verified TLS trust snapshot required")
	}
	lifecycle, cancel := context.WithCancel(context.Background())
	return &Client{options: options, binder: binder, changed: make(chan struct{}), lifecycle: lifecycle, cancel: cancel, gate: make(chan struct{}, 1)}, nil
}

func NewKeytab(options KeytabOptions) (*Client, error) {
	profile, err := adldap.ValidateReadProfile(options.ReadProfile)
	if err != nil {
		return nil, err
	}
	options.ReadProfile = profile
	options.Discovery.Hooks = options.Discovery.Hooks.WithDiagnostics(options.Hooks)
	locator, err := discovery.New(options.Discovery)
	if err != nil {
		return nil, err
	}
	provider, err := kdcdiscovery.New(locator, options.Realm, options.Hooks)
	if err != nil {
		return nil, errors.Join(err, locator.Close(context.Background()))
	}
	credentials, err := kerberos.New(kerberos.Options{Source: kerberos.SourceKeytab, Keytab: options.Keytab,
		Principal: options.Principal, PrincipalSelector: options.PrincipalSelector, PrincipalMethods: options.PrincipalMethods,
		Realm: options.Realm, KDCProvider: provider, Hooks: options.Hooks})
	if err != nil {
		return nil, errors.Join(err, locator.Close(context.Background()))
	}
	client, err := New(Options{Locator: locator, Credentials: credentials, Realm: options.Realm, BaseDN: options.BaseDN,
		Trust: options.Trust, Protection: options.Protection, DialContext: options.DialContext, Hooks: options.Hooks, ReadProfile: options.ReadProfile})
	if err != nil {
		return nil, errors.Join(err, credentials.Close(context.Background()), locator.Close(context.Background()))
	}
	client.owned = true
	return client, nil
}

func (client *Client) begin(ctx context.Context) (context.Context, func(error) error, error) {
	if ctx == nil {
		return nil, nil, fmt.Errorf("AD operation context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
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
	canceled := make(chan struct{})
	stop := context.AfterFunc(client.lifecycle, func() { defer close(canceled); cancel() })
	finish := func() {
		if !stop() {
			<-canceled
		}
		cancel()
		client.mu.Lock()
		client.active--
		close(client.changed)
		client.changed = make(chan struct{})
		client.mu.Unlock()
	}
	select {
	case client.gate <- struct{}{}:
		if err := errors.Join(work.Err(), client.lifecycle.Err()); err != nil {
			<-client.gate
			finish()
			return nil, nil, err
		}
		if client.pinnedFailure != nil {
			err := client.pinnedFailure
			<-client.gate
			finish()
			return nil, nil, err
		}
		if endpoint, ok := client.PinnedEndpoint(); ok {
			work = context.WithValue(work, endpointKey{}, endpoint)
		}
		auth, err := client.acquireAuthentication(work)
		if err == nil && auth != nil {
			err = client.acceptAuthentication(auth)
		}
		if err != nil {
			err = errors.Join(err, work.Err(), client.lifecycle.Err(), client.dropSession(work))
			if auth != nil {
				auth.lease.Release()
			}
			<-client.gate
			finish()
			return nil, nil, err
		}
		stopAuth := func() bool { return true }
		authCanceled := make(chan struct{})
		if auth != nil {
			work = context.WithValue(work, authenticationKey{}, auth)
			stopAuth = context.AfterFunc(auth.validity, func() { defer close(authCanceled); cancel() })
			if client.session != nil && client.sessionIdentity != auth.identity {
				if err := client.dropSession(work); err != nil {
					if !stopAuth() {
						<-authCanceled
					}
					auth.lease.Release()
					<-client.gate
					finish()
					return nil, nil, err
				}
			}
		}
		return work, func(resultErr error) error {
			if !stopAuth() {
				<-authCanceled
			}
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
			<-client.gate
			finish()
			return resultErr
		}, nil
	case <-work.Done():
		err := work.Err()
		finish()
		return nil, nil, err
	}
}

type searcher struct {
	client *adldap.Client
	err    error
}

func (search *searcher) Search(ctx context.Context, request *ldap.SearchRequest) ([]adldap.Entry, error) {
	rows, err := search.client.Search(ctx, request)
	search.err = errors.Join(search.err, err)
	return rows, err
}

// FindUnique performs one complete authenticated read with no automatic replay.
// Directory absence/ambiguity is not attributed as a transport failure. Each
// call consults current discovery; no referrals or other domains are inferred.
func (client *Client) FindUnique(ctx context.Context, selector directory.Selector, attributes []string) (entry *adldap.Entry, resultErr error) {
	return client.findUnique(ctx, selector, attributes, SearchOptions{})
}

func (client *Client) findUnique(ctx context.Context, selector directory.Selector, attributes []string, options SearchOptions) (entry *adldap.Entry, resultErr error) {
	entry, _, resultErr = client.findUniqueWithProvenance(ctx, selector, attributes, options)
	return entry, resultErr
}

// FindUniqueWithProvenance returns a complete unique read and its own routing
// receipt, not a racy last-operation snapshot. The receipt may disclose topology.
func (client *Client) FindUniqueWithProvenance(ctx context.Context, selector directory.Selector, attributes []string) (*Entry, EndpointProvenance, error) {
	return client.findUniqueWithProvenance(ctx, selector, attributes, SearchOptions{})
}

func (client *Client) findUniqueWithProvenance(ctx context.Context, selector directory.Selector, attributes []string, options SearchOptions) (entry *adldap.Entry, provenance EndpointProvenance, resultErr error) {
	if endpoint, ok := client.PinnedEndpoint(); ok {
		provenance = EndpointProvenance{Source: EndpointExplicit, Endpoint: endpoint}
	}
	var finish func(error) error
	defer func() {
		if finish != nil {
			resultErr = finish(resultErr)
			if resultErr != nil {
				entry = nil
			}
		}
	}()
	ctx, observed := client.options.Hooks.StartOperation(ctx, "ad_find_unique")
	defer func() { observed(resultErr) }()
	var err error
	ctx, finish, err = client.begin(ctx)
	if err != nil {
		return nil, provenance, err
	}
	started := time.Now()
	defer func() { client.options.Hooks.Completed(ctx, "ad_find_unique", started, resultErr) }()
	entry, resultErr = client.read(ctx, true, &provenance, func(search *searcher, base string) (*adldap.Entry, error) {
		return directory.FindUnique(ctx, policySearcher{search: search, options: options}, base, selector, attributes)
	})
	return entry, provenance, resultErr
}

// Search performs a complete, bounded, authenticated LDAP search without
// replaying failed reads. The caller supplies the exact base, filter, scope,
// attributes and non-paging controls; paging is owned by the bounded engine.
// An empty base remains RootDSE, not the default base.
// Requests must not be mutated concurrently. Results are owned snapshots.
func (client *Client) Search(ctx context.Context, request *ldap.SearchRequest) (entries []adldap.Entry, resultErr error) {
	return client.SearchWithOptions(ctx, request, SearchOptions{})
}

// SearchWithOptions applies a copied policy to this operation only. It never
// replays a failed search without its critical controls.
func (client *Client) SearchWithOptions(ctx context.Context, request *ldap.SearchRequest, options SearchOptions) (entries []adldap.Entry, resultErr error) {
	entries, _, resultErr = client.SearchWithProvenance(ctx, request, options)
	return entries, resultErr
}

// SearchWithProvenance returns a complete read and per-operation target/socket
// evidence. A receipt on error never authorizes partial data or proves a DC's
// physical identity. Existing Search/WithSearchOptions behavior is unchanged.
func (client *Client) SearchWithProvenance(ctx context.Context, request *ldap.SearchRequest, options SearchOptions) (entries []Entry, provenance EndpointProvenance, resultErr error) {
	if endpoint, ok := client.PinnedEndpoint(); ok {
		provenance = EndpointProvenance{Source: EndpointExplicit, Endpoint: endpoint}
	}
	var finish func(error) error
	defer func() {
		if finish != nil {
			resultErr = finish(resultErr)
			if resultErr != nil {
				entries = nil
			}
		}
	}()
	ctx, observed := client.options.Hooks.StartOperation(ctx, "ad_search")
	defer func() { observed(resultErr) }()
	var err error
	ctx, finish, err = client.begin(ctx)
	if err != nil {
		return nil, provenance, err
	}
	started := time.Now()
	defer func() { client.options.Hooks.Completed(ctx, "ad_search", started, resultErr) }()
	private, err := searchRequest(request, options)
	if err != nil {
		return nil, provenance, err
	}
	_, resultErr = client.read(ctx, false, &provenance, func(search *searcher, _ string) (*adldap.Entry, error) {
		var err error
		entries, err = search.Search(ctx, private)
		return nil, err
	})
	if resultErr != nil {
		entries = nil
	}
	return entries, provenance, resultErr
}

func (client *Client) read(ctx context.Context, defaultBase bool, provenance *EndpointProvenance, operation func(*searcher, string) (*adldap.Entry, error)) (entry *adldap.Entry, resultErr error) {
	var attempt discovery.Attempt
	var selected discovery.Endpoint
	if client.options.Endpoint != nil {
		var err error
		selected, err = client.pinnedCandidate(ctx)
		if err != nil {
			return nil, err
		}
	} else {
		found, err := client.options.Locator.Locate(ctx, discovery.Request{Role: discovery.RoleLDAP})
		if err != nil {
			return nil, err
		}
		var failures []error
		admitted := false
		for _, candidate := range found.Candidates {
			token, err := client.options.Locator.BeginAttempt(candidate)
			if errors.Is(err, discovery.ErrBackoff) {
				failures = append(failures, err)
				continue
			}
			if err != nil {
				return nil, err
			}
			attempt, selected, admitted = token, candidate, true
			break
		}
		if !admitted {
			return nil, errors.Join(append(failures, discovery.ErrBackoff)...)
		}
	}
	search := &searcher{}
	defer func() {
		*provenance = client.provenance(selected)
		if client.options.Endpoint != nil {
			if search.err != nil && !(client.options.ReadProfile.KeepPermissionRejectedSession && errors.Is(search.err, ldapread.ErrPermissionRejected)) {
				client.pinnedFailure = errors.Join(ErrPinnedFailed, search.err)
				resultErr = errors.Join(resultErr, client.pinnedFailure)
			}
			return
		}
		outcome := search.err
		if ldap.IsErrorWithCode(outcome, ldap.LDAPResultBusy) || ldap.IsErrorWithCode(outcome, ldap.LDAPResultUnavailable) {
			outcome = errors.Join(outcome, &net.DNSError{Err: "LDAP service unavailable", IsTemporary: true})
		}
		if err := client.options.Locator.FinishAttempt(attempt, outcome); err != nil {
			entry = nil
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if err := client.selectSession(ctx, selected); err != nil {
		search.err = err
		return nil, err
	}
	search.client = client.session
	base := client.base
	if defaultBase && base == "" {
		metadata, err := directory.RootDSE(ctx, search)
		if err != nil {
			return nil, err
		}
		base, err = directory.SingleValue(metadata, "defaultNamingContext")
		if err != nil {
			return nil, err
		}
		if _, err := ldap.ParseDN(base); err != nil {
			return nil, errors.Join(directory.ErrMalformed, err)
		}
		client.base = base
	}
	return operation(search, base)
}

func (client *Client) selectSession(ctx context.Context, endpoint discovery.Endpoint) error {
	if client.session != nil && client.endpoint.Address() == endpoint.Address() && slices.Equal(client.endpoint.Addresses, endpoint.Addresses) {
		return nil
	}
	if client.session != nil {
		err := client.session.Close(ctx)
		client.session, client.base = nil, ""
		if err != nil {
			return err
		}
	}
	addresses := make([]string, len(endpoint.Addresses))
	for index, address := range endpoint.Addresses {
		addresses[index] = net.JoinHostPort(address.String(), strconv.Itoa(int(endpoint.Port)))
	}
	var singleUse *bool
	if client.options.Endpoint != nil {
		singleUse = new(bool)
	}
	client.dialAddress, client.peer, client.connectionID = "", "", 0
	session, err := adldap.New(adldap.Options{Endpoint: "ldap://" + endpoint.Address(), Trust: client.options.Trust,
		Protection: client.options.Protection, Binder: client.binder, Hooks: client.options.Hooks, ReadProfile: client.options.ReadProfile,
		EnableMutations: client.options.EnableMutations,
		Dialer: addressDialer{addresses: addresses, dial: client.options.DialContext, singleUse: singleUse, connected: func(address, peer string) {
			client.dialAddress, client.peer = address, peer
			client.connectionID = client.connectionNumber()
			if client.options.Endpoint != nil {
				target, _ := netip.ParseAddrPort(address)
				client.pinnedAddresses = []netip.Addr{target.Addr()}
				client.endpoint.Addresses = slices.Clone(client.pinnedAddresses)
			}
		}}})
	if err != nil {
		return err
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
		return session.Close(ctx)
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
	if err == nil && dialer.connected != nil {
		if dialer.singleUse != nil {
			*dialer.singleUse = true
		}
		target := connection.(*endpointConnection)
		peer := ""
		if target.RemoteAddr() != nil {
			peer = target.RemoteAddr().String()
		}
		dialer.connected(target.address, peer)
	}
	return connection, err
}

// Close stops admission and joins queries/hooks, then closes owned sessions,
// credentials, discovery and AD-aware DNS in that order. Borrowed owners remain open.
// A canceled cleanup still stops work; a later Close can finish the drain.
func (client *Client) Close(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("AD cleanup context is nil")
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
			return ctx.Err()
		}
	}
	select {
	case client.gate <- struct{}{}:
		defer func() { <-client.gate }()
	case <-ctx.Done():
		return ctx.Err()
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
	if client.owned {
		result = errors.Join(result, client.options.Credentials.Close(ctx), client.options.Locator.Close(ctx))
	}
	if client.discoveryDNS != nil {
		result = errors.Join(result, client.discoveryDNS.Close(ctx))
	}
	if client.dns != nil {
		result = errors.Join(result, client.dns.Close(ctx))
	}
	return result
}
