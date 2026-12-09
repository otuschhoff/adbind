// Package ldap owns fixed-endpoint protected LDAP sessions, bounded reads and
// explicitly enabled bounded mutations.
// It does not import discovery, Kerberos, POSIX mapping or application state.
package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	ldapwire "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	transport "github.com/otuschhoff/adbind/ad/internal/ldaptransport"
	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/observe"
)

var (
	// ErrClosed indicates that the client no longer admits operations.
	ErrClosed = errors.New("LDAP client closed")
	// ErrCapacity indicates that a complete read exceeded a configured budget.
	ErrCapacity = errors.New("LDAP read capacity exceeded")
	// ErrMalformed indicates an invalid LDAP search request or response.
	ErrMalformed = ldapread.ErrMalformed
	// ErrReferralRejected indicates that the client refused to follow a referral.
	ErrReferralRejected = ldapread.ErrReferralRejected
	// ErrProtection identifies a failure to establish or maintain required protection.
	ErrProtection = transport.ErrProtection
	// ErrUnsupportedProtection indicates that the requested protection mode is unavailable.
	ErrUnsupportedProtection = transport.ErrUnsupportedProtection
	// ErrUnsupportedResponseControl indicates an unsupported LDAP response control.
	ErrUnsupportedResponseControl = transport.ErrUnsupportedResponseControl
)

const (
	defaultPageSize   = 256
	defaultMaxEntries = 1000
	defaultMaxBytes   = 16 << 20
	maxPageSize       = 4096
	maxReadEntries    = 100000
	minReadBytes      = 1024
	maxReadBytes      = 256 << 20
)

type (
	// Trust is a snapshot of the roots and policy used to verify LDAP peers.
	Trust = transport.Trust
	// TrustPolicy selects the certificate sources and protection policy.
	TrustPolicy = transport.Policy
	// ProtectionError reports failure to establish the required LDAP protection.
	ProtectionError = transport.ProtectionError
	// Dialer opens the socket for the client's fixed endpoint.
	Dialer = transport.Dialer
)

// ValidateTrustPolicy checks protection and revocation modes without reading
// certificate files, consulting the host trust store, or opening a connection.
func ValidateTrustPolicy(policy TrustPolicy) error {
	return transport.ValidatePolicy(policy) //nolint:wrapcheck // Preserve the typed protection error.
}

// NewTrust loads a trust snapshot separately from the no-I/O client constructor.
func NewTrust(policy TrustPolicy) (*Trust, error) {
	return transport.NewTrust(policy) //nolint:wrapcheck // Preserve the underlying trust error.
}

// NewTrustFromPEM builds a trust snapshot using explicit PEM roots.
func NewTrustFromPEM(policy TrustPolicy, body []byte) (*Trust, error) {
	return transport.NewTrustFromPEM(policy, body) //nolint:wrapcheck // Preserve the underlying trust error.
}

// NewTrustWithDiagnostics loads the host trust snapshot and any configured CA
// file. It reports optional host trust warnings synchronously to warnf, which
// may be nil and is not retained. Fatal loading errors are returned.
func NewTrustWithDiagnostics(policy TrustPolicy, warnf func(format string, args ...any)) (*Trust, error) {
	return transport.NewTrustWithDiagnostics(policy, warnf) //nolint:wrapcheck // Preserve the underlying trust error.
}

// NewTrustFromPEMWithDiagnostics loads the host trust snapshot and uses body
// instead of opening the policy's CA file. Warnings have the same callback
// contract as [NewTrustWithDiagnostics].
func NewTrustFromPEMWithDiagnostics(policy TrustPolicy, body []byte, warnf func(format string, args ...any)) (*Trust, error) {
	return transport.NewTrustFromPEMWithDiagnostics(policy, body, warnf) //nolint:wrapcheck // Preserve the underlying trust error.
}

// SecurityContext is a scoped binder operation, never a shared credential client.
type SecurityContext interface {
	transport.MachineClient
	RequireConfidentiality() error
}

// Binder is borrowed. Returned contexts transfer to the session and are deleted
// on failed setup or session close. Implementations must honor cancellation.
type Binder interface {
	SPN(string) (string, error)
	NewContext(context.Context, string, *tls.ConnectionState) (SecurityContext, error)
}

// Options configures a fixed-endpoint client and its operation limits.
type Options struct {
	Endpoint                       string
	Trust                          *Trust
	Protection                     string
	Dialer                         Dialer
	Binder                         Binder
	PageSize, MaxEntries, MaxBytes int
	Hooks                          observe.Hooks
	ReadProfile                    ReadProfile
	// EnableMutations opts into bounded writes on this fixed endpoint.
	EnableMutations bool
}

// Client serializes operations on one lazily connected session. Cancellation
// closes only the exclusively held session; it never closes another request's.
// A later operation may create a fresh session; failed reads are not replayed.
type Client struct {
	mu        sync.Mutex
	options   Options
	host      string
	server    string
	ctx       context.Context
	cancel    context.CancelFunc
	gate      chan struct{}
	closed    bool
	active    int
	changed   chan struct{}
	session   *ldapwire.Conn
	raw       net.Conn
	readError *atomic.Pointer[error]
	mutation  *transport.MutationTracker
}

// Attribute contains the name and exact binary values of a returned attribute.
type Attribute struct {
	Name   string
	Values [][]byte
}

// Entry is an owned snapshot with no pooled connection or schema requirements.
type Entry struct {
	DN         string
	Attributes []Attribute
}

const protectionTLS = "tls"

// New validates options without dialing or acquiring credentials.
func New(options Options) (*Client, error) {
	endpoint, err := transport.Endpoint(options.Endpoint)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve endpoint validation errors.
	}
	if options.Protection == "" {
		options.Protection = protectionTLS
	}
	if err = validateProtection(options, endpoint); err != nil {
		return nil, err
	}
	if err = normalizeReadOptions(&options); err != nil {
		return nil, err
	}
	if options.Hooks.Component() == "" {
		options.Hooks = options.Hooks.WithComponent("ldap")
	}
	ctx, cancel := context.WithCancel(context.Background())
	client := &Client{
		options: options, host: endpoint.Hostname(), server: transport.EndpointAddress(endpoint),
		ctx: ctx, cancel: cancel, gate: make(chan struct{}, 1), changed: make(chan struct{}),
	}
	if options.EnableMutations {
		client.mutation = new(transport.MutationTracker)
	}
	return client, nil
}

func validateProtection(options Options, endpoint *url.URL) error {
	if err := transport.ValidatePolicy(transport.Policy{Protection: options.Protection}); err != nil {
		return err //nolint:wrapcheck // Preserve the original policy error.
	}
	if options.Protection == protectionTLS && options.Trust == nil {
		return errors.New("verified TLS trust snapshot required")
	}
	if options.Protection == "gss_seal" && (options.Binder == nil || endpoint.Scheme != "ldap") {
		return errors.New("gss_seal requires an explicit binder and ldap:// endpoint")
	}
	return nil
}

func normalizeReadOptions(options *Options) error {
	if options.PageSize != 0 || options.MaxEntries != 0 || options.MaxBytes != 0 {
		legacy, err := legacyReadProfile(*options)
		if err != nil {
			return err
		}
		options.ReadProfile = legacy
	}
	profile, err := ValidateReadProfile(options.ReadProfile)
	if err != nil {
		return err
	}
	options.ReadProfile = profile
	options.PageSize, options.MaxEntries, options.MaxBytes = profile.PageSize, profile.MaxEntries, profile.MaxBytes
	return nil
}

func legacyReadProfile(options Options) (ReadProfile, error) {
	if options.ReadProfile != (ReadProfile{}) {
		return ReadProfile{}, fmt.Errorf("%w: select ReadProfile or legacy read fields, not both", ErrInvalidReadProfile)
	}
	size, entries := options.PageSize, options.MaxEntries
	if size == 0 {
		size = defaultPageSize
	}
	if entries == 0 {
		entries = defaultMaxEntries
	}
	if size < 1 || size > maxPageSize || entries < 1 || entries > maxReadEntries {
		return ReadProfile{}, fmt.Errorf("%w: legacy page/entry bounds are invalid", ErrInvalidReadProfile)
	}
	return ReadProfile{PageSize: min(size, entries), MaxEntries: entries, MaxBytes: options.MaxBytes}, nil
}

func (client *Client) begin(ctx context.Context) (context.Context, func(), error) {
	if ctx == nil {
		return nil, nil, errors.New("LDAP operation context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err //nolint:wrapcheck // Preserve the context sentinel.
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
	stop := context.AfterFunc(client.ctx, func() { defer close(canceled); cancel() })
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
		if err := work.Err(); err != nil {
			<-client.gate
			finish()
			return nil, nil, err //nolint:wrapcheck // Preserve the context sentinel after admission.
		}
		return work, func() { <-client.gate; finish() }, nil
	case <-work.Done():
		err := work.Err()
		finish()
		return nil, nil, err //nolint:wrapcheck // Preserve the context sentinel while queued.
	}
}

// Search reads base objects without paging and requires complete paging receipts
// for other scopes. It refuses partial results, multi-entry base objects,
// referrals, repeated cookies and aggregate record/byte limit violations.
// The request is copied; controls are not mutated.
func (client *Client) Search(ctx context.Context, request *ldapwire.SearchRequest) (entries []Entry, resultErr error) { //nolint:nonamedreturns // Keep the public declaration; cleanup and observation use the final error.
	ctx, observed := client.options.Hooks.StartOperation(ctx, "ldap_search")
	defer func() { observed(transport.ObserveError(resultErr)) }()
	ctx, finish, err := client.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	started := time.Now()
	defer func() { client.options.Hooks.Completed(ctx, "ldap_search", started, transport.ObserveError(resultErr)) }()
	if request == nil {
		return nil, errors.New("LDAP search request required")
	}
	if validationErr := ldapread.ValidatePagingControls(request); validationErr != nil {
		return nil, validationErr //nolint:wrapcheck // Preserve the shared request-validation error.
	}
	if connectErr := client.connect(ctx); connectErr != nil {
		return nil, connectErr
	}
	stop := conn.CloseOnCancel(ctx, client.raw)
	defer stop()
	keep := false
	defer func() {
		if !keep {
			resultErr = errors.Join(resultErr, client.disconnect())
		}
	}()
	entries, keep, err = client.searchConnected(ctx, request)
	return entries, err
}

func (client *Client) searchConnected(ctx context.Context, request *ldapwire.SearchRequest) ([]Entry, bool, error) {
	limit := client.options.MaxEntries
	if request.SizeLimit > 0 && request.SizeLimit < limit {
		limit = request.SizeLimit
	}
	size := min(client.options.PageSize, limit)
	profile := client.options.ReadProfile
	profile.MaxEntries = limit
	permissionRejected := false
	rows, err := ldapread.Paging(ctx, func(ctx context.Context, query *ldapwire.SearchRequest) (*ldapwire.SearchResult, error) {
		result, rejected, pageErr := client.searchPage(ctx, query, profile)
		permissionRejected = permissionRejected || rejected
		return result, pageErr
	}, request, ldapread.PagingOptions{
		PageSize: size, MaxEntries: limit, MaxBytes: client.options.MaxBytes, Strict: true,
		Unpaged: profile.Paging == PagingUnpaged, RejectPagingControls: true, CountControlBytes: true,
	})
	if err != nil {
		if profile.KeepPermissionRejectedSession && permissionRejected && ctx.Err() == nil && !client.session.IsClosing() {
			return nil, true, errors.Join(ldapread.ErrPermissionRejected, err)
		}
		if ldapwire.IsErrorWithCode(err, ldapwire.LDAPResultAdminLimitExceeded) {
			err = errors.Join(ErrCapacity, err)
		}
		return nil, false, err
	}
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, false, cancelErr //nolint:wrapcheck // Preserve cancellation observed after the last page.
	}
	entries, snapshotErr := snapshotEntries(rows)
	return entries, snapshotErr == nil, snapshotErr
}

func (client *Client) searchPage(ctx context.Context, query *ldapwire.SearchRequest, profile ReadProfile) (*ldapwire.SearchResult, bool, error) {
	// The operation context owns expiry and response-producer drain.
	client.session.SetTimeout(0)
	started := time.Now()
	event := client.exchangeEvent("search")
	finish := func(string, bool, error) {}
	response := false
	var startedHook func()
	if client.options.Hooks.Trace != nil && !client.session.IsClosing() {
		startedHook = func() {
			_, finish = client.options.Hooks.StartAttempt(ctx, observe.ExchangeTrace, event)
		}
	}
	result, err := ldapread.SearchBoundedWithProfileObserved(ctx, client.session, query, profile,
		startedHook, func() { response = true })
	rejected := false
	if err != nil && client.readError != nil {
		if recorded := client.readError.Load(); recorded != nil {
			err = errors.Join(err, *recorded)
		}
		// Only a direct LDAP reply qualifies; joined transport failures must discard the session.
		reply, ok := err.(*ldapwire.Error) //nolint:errorlint // Do not unwrap a joined transport failure.
		rejected = ok && response && reply.ResultCode == ldapwire.LDAPResultInsufficientAccessRights
	}
	observedErr := transport.ObserveError(err)
	finish(event.Address, response, observedErr)
	client.options.Hooks.Exchanged(ctx, event, started, observedErr)
	return result, rejected, err
}

func snapshotEntries(rows []*ldapwire.Entry) ([]Entry, error) {
	entries := make([]Entry, len(rows))
	for index, row := range rows {
		entry := Entry{DN: row.DN, Attributes: make([]Attribute, len(row.Attributes))}
		for position, attribute := range row.Attributes {
			if attribute == nil {
				return nil, ErrMalformed
			}
			entry.Attributes[position] = Attribute{Name: attribute.Name, Values: snapshotValues(attribute)}
		}
		entries[index] = entry
	}
	return entries, nil
}

func snapshotValues(attribute *ldapwire.EntryAttribute) [][]byte {
	if len(attribute.ByteValues) == 0 {
		values := make([][]byte, len(attribute.Values))
		for index, value := range attribute.Values {
			if value != "" {
				values[index] = []byte(value)
			}
		}
		return values
	}
	values := make([][]byte, len(attribute.ByteValues))
	for index, value := range attribute.ByteValues {
		if len(value) != 0 {
			values[index] = slices.Clone(value)
		}
	}
	return values
}

func (client *Client) exchangeEvent(request string) observe.ExchangeEvent {
	event := observe.ExchangeEvent{Protocol: "ldap", Request: request, Server: client.server, Transport: "tcp"}
	if client.raw != nil && client.raw.RemoteAddr() != nil {
		event.Address = client.raw.RemoteAddr().String()
	}
	return event
}

func (client *Client) connect(ctx context.Context) (resultErr error) {
	if client.session != nil && !client.session.IsClosing() {
		return nil
	}
	ctx, observed := client.options.Hooks.StartOperation(ctx, "ldap_connect")
	defer func() { observed(transport.ObserveError(resultErr)) }()
	profile := client.options.ReadProfile
	readError := new(atomic.Pointer[error])
	client.readError = readError
	ctx = transport.WithOptions(ctx, transport.Options{
		ProxyFrames: true, Hooks: client.options.Hooks,
		Mutation:         client.mutation,
		OperationTimeout: profile.OperationTimeout, MaxFrameBytes: profile.MaxFrameBytes,
		MaxBERNodes: 8 + profile.MaxAttributes*3 + profile.MaxValues,
		// The wire dependency flattens decoder errors; retain their typed cause.
		FrameError: func(err error) {
			if errors.Is(err, transport.ErrProxyProtocol) {
				readError.CompareAndSwap(nil, &err)
			}
		},
	})
	started := time.Now()
	defer func() {
		client.options.Hooks.Exchanged(ctx, client.exchangeEvent("connect"), started, transport.ObserveError(resultErr))
	}()
	if err := client.disconnect(); err != nil {
		return err
	}
	return client.dial(ctx)
}

func (client *Client) dial(ctx context.Context) error {
	var trust *tls.Config
	var err error
	if client.options.Protection == protectionTLS {
		trust, err = client.options.Trust.TLSConfig(client.host)
		if err != nil {
			return err //nolint:wrapcheck // Preserve the original TLS trust error.
		}
	}
	if client.options.Binder == nil {
		client.session, client.raw, err = transport.Dial(ctx, client.options.Endpoint, trust, client.options.Dialer, nil)
		return err //nolint:wrapcheck // Preserve protected transport errors.
	}
	spn, spnErr := client.options.Binder.SPN(client.host)
	if spnErr != nil {
		return spnErr //nolint:wrapcheck // Preserve errors from the borrowed binder.
	}
	client.session, client.raw, err = transport.DialMachine(ctx, client.options.Endpoint, trust, client.options.Dialer, nil,
		transport.MachineBind{SPN: spn, Protection: client.options.Protection, Proxy: true, NewContext: client.newSecurityContext})
	return err //nolint:wrapcheck // Preserve protected transport errors.
}

//nolint:ireturn // The machine binder requires a factory for an interface owned by the session.
func (client *Client) newSecurityContext(ctx context.Context, state *tls.ConnectionState) (transport.MachineClient, error) {
	security, err := client.options.Binder.NewContext(ctx, client.host, state)
	if err != nil {
		if security != nil {
			err = errors.Join(err, security.DeleteSecContext())
		}
		return nil, err
	}
	if security == nil {
		return nil, errors.Join(ErrProtection, errors.New("binder returned no security context"))
	}
	if client.options.Protection == "gss_seal" {
		if requireErr := security.RequireConfidentiality(); requireErr != nil {
			return nil, errors.Join(requireErr, security.DeleteSecContext())
		}
	}
	return security, nil
}

func (client *Client) disconnect() error {
	session, raw := client.session, client.raw
	client.session, client.raw = nil, nil
	if session != nil {
		return session.Close() //nolint:wrapcheck // Report the original session cleanup error.
	}
	if raw != nil {
		return raw.Close() //nolint:wrapcheck // Report the original socket cleanup error.
	}
	return nil
}

// Close stops admission and joins active/queued operations and diagnostics.
// A canceled cleanup still stops work; a later Close may complete the drain.
func (client *Client) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("LDAP cleanup context is nil")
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
			// No operation can hold the gate after decrementing active.
			client.gate <- struct{}{}
			err := client.disconnect()
			<-client.gate
			return err
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err() //nolint:wrapcheck // Preserve the cleanup context sentinel.
		}
	}
}
