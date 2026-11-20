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
	ErrClosed                     = errors.New("LDAP client closed")
	ErrCapacity                   = errors.New("LDAP read capacity exceeded")
	ErrMalformed                  = ldapread.ErrMalformed
	ErrReferralRejected           = ldapread.ErrReferralRejected
	ErrProtection                 = transport.ErrProtection
	ErrUnsupportedProtection      = transport.ErrUnsupportedProtection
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
	Trust           = transport.Trust
	TrustPolicy     = transport.Policy
	ProtectionError = transport.ProtectionError
	Dialer          = transport.Dialer
)

// Trust loading is explicit I/O, separate from the no-I/O client constructor.
func NewTrust(policy TrustPolicy) (*Trust, error) { return transport.NewTrust(policy) }

func NewTrustFromPEM(policy TrustPolicy, body []byte) (*Trust, error) {
	return transport.NewTrustFromPEM(policy, body)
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

type Attribute struct {
	Name   string
	Values [][]byte
}

// Entry is an owned snapshot with no pooled connection or schema requirements.
type Entry struct {
	DN         string
	Attributes []Attribute
}

func New(options Options) (*Client, error) {
	endpoint, err := transport.Endpoint(options.Endpoint)
	if err != nil {
		return nil, err
	}
	if options.Protection == "" {
		options.Protection = "tls"
	}
	if err := transport.ValidatePolicy(transport.Policy{Protection: options.Protection}); err != nil {
		return nil, err
	}
	if options.Protection == "tls" && options.Trust == nil {
		return nil, fmt.Errorf("verified TLS trust snapshot required")
	}
	if options.Protection == "gss_seal" && (options.Binder == nil || endpoint.Scheme != "ldap") {
		return nil, fmt.Errorf("gss_seal requires an explicit binder and ldap:// endpoint")
	}
	if options.PageSize != 0 || options.MaxEntries != 0 || options.MaxBytes != 0 {
		if options.ReadProfile != (ReadProfile{}) {
			return nil, fmt.Errorf("%w: select ReadProfile or legacy read fields, not both", ErrInvalidReadProfile)
		}
		size, entries := options.PageSize, options.MaxEntries
		if size == 0 {
			size = defaultPageSize
		}
		if entries == 0 {
			entries = defaultMaxEntries
		}
		if size < 1 || size > maxPageSize || entries < 1 || entries > maxReadEntries {
			return nil, fmt.Errorf("%w: legacy page/entry bounds are invalid", ErrInvalidReadProfile)
		}
		if size > entries {
			size = entries
		}
		options.ReadProfile = ReadProfile{PageSize: size, MaxEntries: entries, MaxBytes: options.MaxBytes}
	}
	profile, err := ValidateReadProfile(options.ReadProfile)
	if err != nil {
		return nil, err
	}
	options.ReadProfile = profile
	options.PageSize, options.MaxEntries, options.MaxBytes = profile.PageSize, profile.MaxEntries, profile.MaxBytes
	ctx, cancel := context.WithCancel(context.Background())
	port := endpoint.Port()
	if port == "" {
		port = "389"
		if endpoint.Scheme == "ldaps" {
			port = "636"
		}
	}
	client := &Client{
		options: options, host: endpoint.Hostname(), server: net.JoinHostPort(endpoint.Hostname(), port),
		ctx: ctx, cancel: cancel, gate: make(chan struct{}, 1), changed: make(chan struct{}),
	}
	if options.EnableMutations {
		client.mutation = new(transport.MutationTracker)
	}
	return client, nil
}

func (client *Client) begin(ctx context.Context) (context.Context, func(), error) {
	if ctx == nil {
		return nil, nil, fmt.Errorf("LDAP operation context is nil")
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
			return nil, nil, err
		}
		return work, func() { <-client.gate; finish() }, nil
	case <-work.Done():
		err := work.Err()
		finish()
		return nil, nil, err
	}
}

// Search reads base objects without paging and requires complete paging receipts
// for other scopes. It refuses partial results, multi-entry base objects,
// referrals, repeated cookies and aggregate record/byte limit violations.
// The request is copied; controls are not mutated.
func (client *Client) Search(ctx context.Context, request *ldapwire.SearchRequest) (entries []Entry, resultErr error) {
	ctx, observed := client.options.Hooks.StartOperation(ctx, "ldap_search")
	defer func() { observed(resultErr) }()
	ctx, finish, err := client.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	started := time.Now()
	defer func() { client.options.Hooks.Completed(ctx, "ldap_search", started, resultErr) }()
	if request == nil {
		return nil, fmt.Errorf("LDAP search request required")
	}
	if err := ldapread.ValidatePagingControls(request); err != nil {
		return nil, err
	}
	if err := client.connect(ctx); err != nil {
		return nil, err
	}
	stop := conn.CloseOnCancel(ctx, client.raw)
	defer stop()
	keep := false
	defer func() {
		if !keep {
			resultErr = errors.Join(resultErr, client.disconnect())
		}
	}()
	limit := client.options.MaxEntries
	if request.SizeLimit > 0 && request.SizeLimit < limit {
		limit = request.SizeLimit
	}
	size := min(client.options.PageSize, limit)
	profile := client.options.ReadProfile
	profile.MaxEntries = limit
	permissionRejected := false
	rows, err := ldapread.Paging(ctx, func(ctx context.Context, query *ldapwire.SearchRequest) (*ldapwire.SearchResult, error) {
		// The finite operation context owns expiry and response-producer drain.
		// A second dependency timer can win the deadline race and erase its cause.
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
		if err != nil && client.readError != nil {
			if recorded := client.readError.Load(); recorded != nil {
				err = errors.Join(err, *recorded)
			}
			if reply, ok := err.(*ldapwire.Error); ok && response && reply.ResultCode == ldapwire.LDAPResultInsufficientAccessRights {
				permissionRejected = true
			}
		}
		finish(event.Address, response, err)
		client.options.Hooks.Exchanged(ctx, event, started, err)
		return result, err
	}, request, ldapread.PagingOptions{
		PageSize: size, MaxEntries: limit, MaxBytes: client.options.MaxBytes, Strict: true,
		Unpaged: profile.Paging == PagingUnpaged, RejectPagingControls: true, CountControlBytes: true,
	})
	if err != nil {
		if profile.KeepPermissionRejectedSession && permissionRejected && ctx.Err() == nil && !client.session.IsClosing() {
			keep = true
			return nil, errors.Join(ldapread.ErrPermissionRejected, err)
		}
		if ldapwire.IsErrorWithCode(err, ldapwire.LDAPResultAdminLimitExceeded) {
			err = errors.Join(ErrCapacity, err)
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries = make([]Entry, len(rows))
	for index, row := range rows {
		entry := Entry{DN: row.DN, Attributes: make([]Attribute, len(row.Attributes))}
		for position, attribute := range row.Attributes {
			if attribute == nil {
				return nil, ErrMalformed
			}
			values := attribute.ByteValues
			if len(values) == 0 {
				values = make([][]byte, len(attribute.Values))
				for index, value := range attribute.Values {
					values[index] = []byte(value)
				}
			}
			copyValues := make([][]byte, len(values))
			for index, value := range values {
				copyValues[index] = append([]byte(nil), value...)
			}
			entry.Attributes[position] = Attribute{Name: attribute.Name, Values: copyValues}
		}
		entries[index] = entry
	}
	keep = true
	return entries, nil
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
	defer func() { observed(resultErr) }()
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
	defer func() { client.options.Hooks.Exchanged(ctx, client.exchangeEvent("connect"), started, resultErr) }()
	if err := client.disconnect(); err != nil {
		return err
	}
	var trust *tls.Config
	var err error
	if client.options.Protection == "tls" {
		trust, err = client.options.Trust.TLSConfig(client.host)
		if err != nil {
			return err
		}
	}
	if client.options.Binder == nil {
		client.session, client.raw, err = transport.Dial(ctx, client.options.Endpoint, trust, client.options.Dialer, nil)
	} else {
		spn, spnErr := client.options.Binder.SPN(client.host)
		if spnErr != nil {
			return spnErr
		}
		client.session, client.raw, err = transport.DialMachine(ctx, client.options.Endpoint, trust, client.options.Dialer, nil,
			transport.MachineBind{
				SPN: spn, Protection: client.options.Protection, Proxy: true,
				NewContext: func(ctx context.Context, state *tls.ConnectionState) (transport.MachineClient, error) {
					security, err := client.options.Binder.NewContext(ctx, client.host, state)
					if err != nil {
						if security != nil {
							err = errors.Join(err, security.DeleteSecContext())
						}
						return nil, err
					}
					if security == nil {
						return nil, errors.Join(ErrProtection, fmt.Errorf("binder returned no security context"))
					}
					if client.options.Protection == "gss_seal" {
						if requireErr := security.RequireConfidentiality(); requireErr != nil {
							return nil, errors.Join(requireErr, security.DeleteSecContext())
						}
					}
					return security, err
				},
			})
	}
	return err
}

func (client *Client) disconnect() error {
	session, raw := client.session, client.raw
	client.session, client.raw = nil, nil
	if session != nil {
		return session.Close()
	}
	if raw != nil {
		return raw.Close()
	}
	return nil
}

// Close stops admission and joins active/queued operations and diagnostics.
// A canceled cleanup still stops work; a later Close may complete the drain.
func (client *Client) Close(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("LDAP cleanup context is nil")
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
			return ctx.Err()
		}
	}
}
