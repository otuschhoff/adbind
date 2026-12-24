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

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	transport "github.com/otuschhoff/adbind/ad/internal/ldaptransport"
	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/observe"
	ldapwire "github.com/otuschhoff/ldap/v3"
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
	// ErrTrustRequired indicates that TLS protection was requested without Trust roots.
	ErrTrustRequired = errors.New(`LDAP TLS protection requires Trust (load CA roots with NewTrust / NewTrustFromPEM, or use Protection "gss_seal")`)
	// ErrUnsupportedProtection indicates that the requested protection mode is unavailable.
	ErrUnsupportedProtection = transport.ErrUnsupportedProtection
	// ErrUnsupportedResponseControl indicates an unsupported LDAP response control.
	ErrUnsupportedResponseControl = transport.ErrUnsupportedResponseControl
)

// Standard LDAP and LDAPS TCP port numbers.
const (
	DefaultPort      = 389
	DefaultLDAPSPort = 636
)

const (
	defaultPageSize      = 256
	defaultMaxEntries    = 1000
	defaultMaxBytes      = 16 << 20
	maxPageSize          = 4096
	maxReadEntries       = 100000
	minReadBytes         = 1024
	maxReadBytes         = 256 << 20
	berEnvelopeNodes     = 8
	berNodesPerAttribute = 3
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
	Endpoint   string
	Trust      *Trust
	Protection string
	Dialer     Dialer
	Binder     Binder
	// ClientCertificate optionally presents an X.509 client certificate during
	// TLS handshakes (Protection == "tls"). The certificate is cloned and
	// validated during [New] and again on each handshake.
	ClientCertificate *tls.Certificate
	// ExternalBind opts into SASL EXTERNAL bind over direct LDAPS (ldaps://)
	// authenticated by ClientCertificate. It cannot be combined with Binder or
	// gss_seal.
	ExternalBind                   bool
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

const (
	protectionTLS     = "tls"
	protectionGSSSeal = "gss_seal"
	schemeLDAP        = "ldap"
	schemeLDAPS       = "ldaps"
)

// New validates options without dialing or acquiring credentials.
func New(options Options) (*Client, error) {
	endpoint, err := transport.Endpoint(options.Endpoint)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve endpoint validation errors.
	}
	if options.Protection == "" {
		options.Protection = protectionTLS
	}
	if err = validateProtection(&options, endpoint); err != nil {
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

func validateProtection(options *Options, endpoint *url.URL) error {
	if err := transport.ValidatePolicy(transport.Policy{Protection: options.Protection}); err != nil {
		return fmt.Errorf("validate LDAP protection policy: %w", err)
	}
	if options.Protection == protectionTLS && options.Trust == nil {
		return ErrTrustRequired
	}
	if options.Protection == protectionGSSSeal && (options.Binder == nil || endpoint.Scheme != schemeLDAP) {
		return errors.New("gss_seal requires an explicit binder and ldap:// endpoint")
	}
	return validateClientCertAndExternal(options, endpoint)
}

func validateClientCertAndExternal(options *Options, endpoint *url.URL) error {
	if options.ClientCertificate != nil {
		if options.Protection != protectionTLS {
			return errors.New("client certificate requires tls protection")
		}
		cloned, err := adtls.CloneClientCertificate(options.ClientCertificate)
		if err != nil {
			return fmt.Errorf("prepare LDAP client certificate: %w", err)
		}
		if valErr := adtls.ValidateClientCertificate(cloned, adtls.ClientCertTLS, time.Time{}); valErr != nil {
			return fmt.Errorf("validate LDAP client certificate: %w", valErr)
		}
		options.ClientCertificate = cloned
	}
	if !options.ExternalBind {
		return nil
	}
	if options.Protection != protectionTLS || endpoint.Scheme != schemeLDAPS {
		return errors.New("SASL EXTERNAL bind requires tls protection over ldaps://")
	}
	if options.ClientCertificate == nil {
		return errors.New("SASL EXTERNAL bind requires ClientCertificate")
	}
	if options.Binder != nil {
		return errors.New("SASL EXTERNAL bind cannot be combined with Binder")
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

// Search reads base objects without paging and requires complete paging receipts
// for other scopes. It refuses partial results, multi-entry base objects,
// referrals, repeated cookies and aggregate record/byte limit violations.
// The request is copied; controls are not mutated.
func (client *Client) Search(ctx context.Context, request *ldapwire.SearchRequest) (entries []Entry, resultErr error) { //nolint:nonamedreturns // Keep the public declaration; cleanup and observation use the final error.
	if client == nil {
		return nil, ErrClosed
	}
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
		return nil, fmt.Errorf("validate LDAP paging controls: %w", validationErr)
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

// Close stops admission and joins active/queued operations and diagnostics.
// A canceled cleanup still stops work; a later Close may complete the drain.
func (client *Client) Close(ctx context.Context) error {
	if client == nil {
		return nil
	}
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
			return fmt.Errorf("drain LDAP client operations: %w", ctx.Err())
		}
	}
}

func (client *Client) begin(ctx context.Context) (context.Context, func(), error) {
	if ctx == nil {
		return nil, nil, errors.New("LDAP operation context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("start LDAP operation: %w", err)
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
		if client.closed {
			close(client.changed)
			client.changed = make(chan struct{})
		}
		client.mu.Unlock()
	}
	select {
	case client.gate <- struct{}{}:
		if err := work.Err(); err != nil {
			<-client.gate
			finish()
			return nil, nil, fmt.Errorf("admit LDAP operation: %w", err)
		}
		return work, func() { <-client.gate; finish() }, nil
	case <-work.Done():
		err := work.Err()
		finish()
		return nil, nil, fmt.Errorf("wait for LDAP operation slot: %w", err)
	}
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
		return nil, false, fmt.Errorf("complete LDAP search: %w", cancelErr)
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
		MaxBERNodes: berEnvelopeNodes + profile.MaxAttributes*berNodesPerAttribute + profile.MaxValues,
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
	trust, err := client.buildDialTLSConfig()
	if err != nil {
		return err
	}
	if client.options.ExternalBind {
		client.session, client.raw, err = transport.DialExternal(ctx, client.options.Endpoint, trust, client.options.Dialer, nil)
		if err != nil {
			return fmt.Errorf("dial EXTERNAL-bound LDAP endpoint: %w", err)
		}
		return nil
	}
	if client.options.Binder == nil {
		client.session, client.raw, err = transport.Dial(ctx, client.options.Endpoint, trust, client.options.Dialer, nil)
		if err != nil {
			return fmt.Errorf("dial LDAP endpoint: %w", err)
		}
		return nil
	}
	spn, spnErr := client.options.Binder.SPN(client.host)
	if spnErr != nil {
		return fmt.Errorf("resolve LDAP SPN: %w", spnErr)
	}
	client.session, client.raw, err = transport.DialMachine(ctx, client.options.Endpoint, trust, client.options.Dialer, nil,
		transport.MachineBind{SPN: spn, Protection: client.options.Protection, Proxy: true, NewContext: client.newSecurityContext})
	if err != nil {
		return fmt.Errorf("dial authenticated LDAP endpoint: %w", err)
	}
	return nil
}

func (client *Client) buildDialTLSConfig() (*tls.Config, error) {
	if client.options.Protection != protectionTLS {
		return nil, nil
	}
	trust, err := client.options.Trust.TLSConfig(client.host)
	if err != nil {
		return nil, fmt.Errorf("build LDAP TLS config: %w", err)
	}
	if client.options.ClientCertificate != nil {
		trust.GetClientCertificate = adtls.ClientCertificateGetter(client.options.ClientCertificate, nil)
	}
	return trust, nil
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
		if err := session.Close(); err != nil {
			return fmt.Errorf("close LDAP session: %w", err)
		}
		return nil
	}
	if raw != nil {
		if err := raw.Close(); err != nil {
			return fmt.Errorf("close LDAP socket: %w", err)
		}
		return nil
	}
	return nil
}
