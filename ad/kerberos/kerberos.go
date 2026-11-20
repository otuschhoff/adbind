// Package kerberos owns bounded, in-memory credentials and scoped leases.
// It neither provisions credentials nor imports discovery or LDAP.
package kerberos

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/internal/kdc"
	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/internal/sspi"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

var (
	ErrClosed             = errors.New("kerberos owner closed")
	ErrCapacity           = errors.New("kerberos capacity exhausted")
	ErrExpired            = credential.ErrClientExpired
	ErrAuthentication     = credential.ErrAuthentication
	ErrCredentialsChanged = errors.New("kerberos credential generation changed")
	ErrUnavailable        = errors.New("kerberos credential source unavailable")
)

const MaxKDCs = 256

// KDCProvider is borrowed. Implementations must honor cancellation and return
// explicit host:port addresses. Cross-realm routing is never inferred.
type KDCProvider interface {
	KDCs(context.Context, string) ([]string, error)
}

type KDCProviderFunc func(context.Context, string) ([]string, error)

func (provider KDCProviderFunc) KDCs(ctx context.Context, realm string) ([]string, error) {
	if provider == nil {
		return nil, fmt.Errorf("nil Kerberos KDC provider")
	}
	return provider(ctx, realm)
}

type Options struct {
	Source Source
	// Nil selects automatic defaults; empty disables all methods. Lists are
	// ordered allowlists, copied at construction. Source narrows the allowlist.
	SourceMethods    []Source
	PrincipalMethods []PrincipalMethod
	Keytab           string
	CCache           string
	// Password requires SourcePassword or an explicit SourceMethods entry.
	// It is retained for on-demand TGT reacquisition until Close completes.
	Password          string
	Principal         string
	PrincipalSelector PrincipalSelector
	Realm             string
	KDCProvider       KDCProvider
	DialContext       func(context.Context, string, string) (net.Conn, error)
	MaxClients        int
	TTL               time.Duration
	Hooks             observe.Hooks
}

// Credentials must not be copied. File replacement retires its previous
// generation; outstanding leases still retain their resources until released.
type Credentials struct {
	mu                sync.Mutex
	options           Options
	cache             *credential.Cache
	username, realm   string
	digest            [32]byte
	known, closed     bool
	generation        uint64
	lifecycle         context.Context
	stop              context.CancelFunc
	active            int
	changed           chan struct{}
	source            Source
	path              string
	selected          bool
	selection         *flight.Group
	discovering       chan struct{}
	attempts          []SourceAttempt
	identityKnown     bool
	nativeActive      int
	nativeCredentials int
	nativeContexts    int
	nativeFailed      map[*nativeReference]func() error
}

type Lease struct {
	owner      *Credentials
	value      *credential.Lease
	generation uint64
	native     *sspi.Credential
	nativeRef  *nativeReference
	released   atomic.Bool
	principals []PrincipalAttempt
}

// Ticket contains nonsecret metadata, never a ticket, session key or client.
type Ticket struct {
	Service string
	Realm   string
	// Expires is ticket EndTime, never credential/context expiry. It is zero
	// when authoritative ticket validity is unavailable (including SSPI).
	Expires  time.Time
	metadata TicketMetadata
}

// New validates configuration without reading a file or starting any work.
func New(options Options) (*Credentials, error) {
	methods, err := sourceMethods(options)
	if err != nil {
		return nil, err
	}
	options.SourceMethods = methods
	options.PrincipalMethods, err = principalMethods(options.PrincipalMethods)
	if err != nil {
		return nil, err
	}
	if slices.Contains(methods, SourceKeytab) && options.Keytab != "" && !filepath.IsAbs(options.Keytab) {
		return nil, fmt.Errorf("absolute keytab path required")
	}
	if slices.Contains(methods, SourceKeytab) && options.Source == SourceKeytab && options.KDCProvider == nil {
		return nil, fmt.Errorf("KDC provider required for keytab credentials")
	}
	username, realm, err := normalizeIdentity(options.Principal, options.Realm)
	if err != nil {
		return nil, err
	}
	if username != "" {
		options.Principal = username + "@" + realm
	}
	options.Realm = realm
	if slices.Contains(methods, SourcePassword) && (options.Password == "" || username == "" || options.KDCProvider == nil) {
		return nil, fmt.Errorf("password credentials require a password, explicit principal and KDC provider")
	}
	if !slices.Contains(methods, SourcePassword) {
		options.Password = ""
	}
	if slices.Contains(methods, SourceCCache) && options.CCache != "" {
		if _, err := cachePath(options.CCache); err != nil {
			return nil, err
		}
	}
	return newOwner(options, username, realm)
}

func newOwner(options Options, username, realm string) (*Credentials, error) {
	cache, err := credential.NewMemoryClientCacheWithOptions(credential.ClientCacheOptions{MaxClients: options.MaxClients, TTL: options.TTL})
	if err != nil {
		return nil, err
	}
	lifecycle, stop := context.WithCancel(context.Background())
	return &Credentials{
		options: options, cache: cache.(*credential.Cache), username: username, realm: realm,
		lifecycle: lifecycle, stop: stop, changed: make(chan struct{}),
		selection: flight.New(options.Hooks), discovering: make(chan struct{}, 1),
	}, nil
}

func (owner *Credentials) begin(ctx context.Context) (context.Context, func(), error) {
	if ctx == nil {
		return nil, nil, fmt.Errorf("kerberos context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	owner.mu.Lock()
	if owner.closed {
		owner.mu.Unlock()
		return nil, nil, ErrClosed
	}
	owner.active++
	owner.mu.Unlock()
	work, cancel := context.WithTimeout(ctx, operationbudget.Timeout(ctx, kdc.RequestTimeout))
	canceled := make(chan struct{})
	stop := context.AfterFunc(owner.lifecycle, func() {
		defer close(canceled)
		cancel()
	})
	return work, func() {
		if !stop() {
			<-canceled
		}
		cancel()
		owner.mu.Lock()
		owner.active--
		close(owner.changed)
		owner.changed = make(chan struct{})
		owner.mu.Unlock()
	}, nil
}

// Acquire obtains a scoped authenticated lease. File sources are reread to detect
// replacement; password sources reacquire a TGT on demand after cache expiry.
func (owner *Credentials) Acquire(ctx context.Context) (result *Lease, resultErr error) {
	ctx, observed := owner.options.Hooks.StartOperation(ctx, "credential_acquire")
	defer func() { observed(resultErr) }()
	ctx, finish, err := owner.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	started := time.Now()
	defer func() { owner.options.Hooks.Completed(ctx, "credential_acquire", started, resultErr) }()
	lease, err := owner.acquire(ctx)
	resultErr = err
	return lease, err
}

func (owner *Credentials) acquire(ctx context.Context) (*Lease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	owner.mu.Lock()
	if owner.closed {
		owner.mu.Unlock()
		return nil, ErrClosed
	}
	pinned, source, path := owner.selected, owner.source, owner.path
	owner.mu.Unlock()
	if pinned {
		return owner.acquireSource(ctx, source, path)
	}
	_, err, _ := owner.selection.Do(ctx, "initial_credentials", func(work context.Context) (any, error) {
		work, finish, err := owner.begin(work)
		if err != nil {
			return nil, err
		}
		defer finish()
		select {
		case owner.discovering <- struct{}{}:
		case <-work.Done():
			return nil, work.Err()
		}
		defer func() { <-owner.discovering }()
		owner.mu.Lock()
		pinned := owner.selected
		owner.mu.Unlock()
		if pinned {
			return nil, nil
		}
		lease, err := owner.discoverSource(work)
		if lease != nil {
			err = errors.Join(err, lease.release(), work.Err())
			owner.mu.Lock()
			if owner.closed {
				err = errors.Join(err, ErrClosed)
			}
			if err == nil {
				owner.selected = true
			} else {
				owner.cache.Clear()
				owner.known, owner.identityKnown = false, false
				owner.attempts[len(owner.attempts)-1].Cause = err
			}
			owner.mu.Unlock()
		}
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	owner.mu.Lock()
	source, path = owner.source, owner.path
	owner.mu.Unlock()
	return owner.acquireSource(ctx, source, path)
}

func (owner *Credentials) discoverSource(ctx context.Context) (*Lease, error) {
	var environment string
	if slices.Contains(owner.options.SourceMethods, SourceCCache) && owner.options.CCache == "" {
		environment = os.Getenv("KRB5CCNAME")
	}
	var attempts []SourceAttempt
	var causes []error
	for _, source := range owner.options.SourceMethods {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		started := time.Now()
		sourceCtx, observed := owner.options.Hooks.StartOperation(ctx, "credential_source")
		path, err := sourcePath(source, owner.options, environment)
		var lease *Lease
		if err == nil {
			lease, err = owner.acquireSource(sourceCtx, source, path)
		}
		attempt := SourceAttempt{Source: source, Cause: err}
		if lease != nil {
			attempt.Principals = lease.principals
		}
		attempts = append(attempts, attempt)
		owner.mu.Lock()
		owner.attempts = slices.Clone(attempts)
		if err == nil {
			owner.source, owner.path = source, path
		}
		owner.mu.Unlock()
		owner.options.Hooks.Completed(ctx, "credential_source", started, err)
		observed(err)
		if err == nil {
			return lease, nil
		}
		owner.mu.Lock()
		owner.cache.Clear()
		owner.known, owner.identityKnown = false, false
		cleanupPending := len(owner.nativeFailed) != 0
		owner.mu.Unlock()
		if cleanupPending {
			return nil, fmt.Errorf("credential discovery stopped with pending native cleanup: %w", err)
		}
		if ctx.Err() != nil || errors.Is(err, ErrClosed) || errors.Is(err, ErrCapacity) {
			return nil, err
		}
		causes = append(causes, fmt.Errorf("%s credential source: %w", source, err))
	}
	return nil, errors.Join(append([]error{fmt.Errorf("%w: no enabled credential source succeeded", ErrUnavailable)}, causes...)...)
}

func (owner *Credentials) acquireSource(ctx context.Context, source Source, path string) (*Lease, error) {
	owner.mu.Lock()
	options := owner.options
	if owner.selected {
		options.Principal = owner.username + "@" + owner.realm
		options.Realm = owner.realm
		options.PrincipalMethods = []PrincipalMethod{PrincipalExplicit}
	}
	readGeneration := owner.generation
	owner.mu.Unlock()
	if source == SourceSSPI {
		return owner.acquireSSPIWithOptions(ctx, options)
	}
	snapshot, err := loadSource(ctx, source, path, options)
	if err != nil {
		owner.invalidate()
		return nil, err
	}
	digest, identity, principals := snapshot.digest, snapshot.identity, snapshot.principals
	snapshot.erase()
	owner.mu.Lock()
	if owner.closed || owner.generation != readGeneration {
		owner.mu.Unlock()
		return nil, ErrCredentialsChanged
	}
	if owner.known && owner.digest != digest {
		owner.generation++
		owner.cache.Clear()
	}
	if owner.identityKnown && (owner.username+"@"+owner.realm != identity.Principal) {
		owner.mu.Unlock()
		return nil, ErrCredentialsChanged
	}
	owner.username = strings.TrimSuffix(identity.Principal, "@"+identity.Realm)
	owner.realm = identity.Realm
	owner.identityKnown = true
	owner.digest, owner.known = digest, true
	generation, epoch := owner.generation, owner.cache.Epoch()
	owner.mu.Unlock()
	value, _, err := owner.cache.AcquireEpoch(ctx, fmt.Sprintf("%x", digest), epoch,
		func(work context.Context) (*client.Client, *credential.Control, error) {
			work = observe.WithScope(work, observe.ScopeFromContext(ctx))
			snapshot, err := loadSource(work, source, path, options)
			if err != nil {
				return nil, nil, err
			}
			defer snapshot.erase()
			if snapshot.digest != digest || snapshot.identity != identity {
				return nil, nil, ErrCredentialsChanged
			}
			config := krbconfig.New()
			credential.Configure(config)
			config.LibDefaults.DefaultRealm = identity.Realm
			config.Realms = []krbconfig.Realm{{Realm: identity.Realm, KDC: []string{credential.ContextKDCURL}}}
			transport := &leasedTransport{owner: owner, ctx: work}
			if source == SourceCCache {
				value, control, err := credential.FromExternal(snapshot.cache, config, transport)
				if err == nil {
					snapshot.cache = nil
				}
				return value, control, err
			}
			if source == SourcePassword {
				return credential.AuthenticatePassword(strings.TrimSuffix(identity.Principal, "@"+identity.Realm), identity.Realm, options.Password, config, transport)
			}
			return credential.Authenticate(strings.TrimSuffix(identity.Principal, "@"+identity.Realm), identity.Realm, snapshot.keytab, config, transport)
		})
	if err != nil {
		if errors.Is(err, credential.ErrClientCapacity) {
			return nil, errors.Join(ErrCapacity, err)
		}
		return nil, err
	}
	owner.mu.Lock()
	current := !owner.closed && owner.generation == generation
	owner.mu.Unlock()
	if !current {
		value.Release()
		return nil, ErrCredentialsChanged
	}
	return &Lease{owner: owner, value: value, generation: generation, principals: principals}, nil
}

func (lease *Lease) Release() {
	_ = lease.release()
}

func (lease *Lease) release() (err error) {
	if lease != nil && lease.native != nil {
		lease.released.Store(true)
		err = lease.native.Close()
		lease.nativeRef.release(err)
	}
	if lease != nil && lease.value != nil {
		lease.value.Release()
	}
	return err
}

// ServiceTicket performs serialized scoped TGS work and returns only metadata.
// Release during use does not destroy that operation's retained reference.
func (lease *Lease) ServiceTicket(ctx context.Context, service string) (answer Ticket, resultErr error) {
	if lease != nil && lease.native != nil {
		return lease.nativeServiceTicket(ctx, service)
	}
	if lease == nil || lease.value == nil || ctx == nil {
		return Ticket{}, fmt.Errorf("invalid Kerberos lease operation")
	}
	ctx, observed := lease.owner.options.Hooks.StartOperation(ctx, "service_ticket")
	defer func() { observed(resultErr) }()
	ctx, finish, err := lease.owner.begin(ctx)
	if err != nil {
		return Ticket{}, err
	}
	defer finish()
	held, err := lease.value.Retain()
	if err != nil {
		return Ticket{}, err
	}
	defer held.Release()
	lease.owner.mu.Lock()
	closed, current := lease.owner.closed, lease.owner.generation == lease.generation
	lease.owner.mu.Unlock()
	if closed {
		return Ticket{}, ErrClosed
	}
	if !current {
		return Ticket{}, ErrCredentialsChanged
	}
	started := time.Now()
	ticket, key, _, details, err := credential.ServiceTicketWithDetails(ctx, held, service)
	defer clear(key.KeyValue)
	if err != nil {
		if errors.Is(err, credential.ErrTicketCapacity) {
			err = errors.Join(ErrCapacity, err)
		}
		lease.owner.options.Hooks.Completed(ctx, "service_ticket", started, err)
		return Ticket{}, err
	}
	metadata := softwareTicketMetadata(ticket, key, details)
	result := Ticket{Service: metadata.Service.Value, Realm: metadata.Realm.Value, Expires: metadata.EndTime.Value, metadata: metadata}
	lease.owner.options.Hooks.Completed(ctx, "service_ticket", started, err)
	return result, err
}

// Close cancels operations, retires cached state and waits for all leases.
// The caller must release leases; a later Close may finish a timed-out drain.
func (owner *Credentials) Close(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("kerberos cleanup context is nil")
	}
	owner.mu.Lock()
	owner.closed = true
	owner.stop()
	owner.mu.Unlock()
	if err := errors.Join(owner.selection.Close(ctx), owner.cache.Close(ctx)); err != nil {
		return err
	}
	for {
		owner.mu.Lock()
		active, changed := owner.active+owner.nativeActive, owner.changed
		pending := make(map[*nativeReference]func() error, len(owner.nativeFailed))
		for ref, cleanup := range owner.nativeFailed {
			pending[ref] = cleanup
		}
		owner.mu.Unlock()
		if active == 0 {
			owner.mu.Lock()
			owner.options.Password = ""
			owner.mu.Unlock()
			return nil
		}
		if len(pending) != 0 {
			for ref, cleanup := range pending {
				if err := ctx.Err(); err != nil {
					return err
				}
				err := cleanup()
				ref.release(err)
				if err != nil {
					return err
				}
			}
			continue
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

type leasedTransport struct {
	mu    sync.RWMutex
	ctx   context.Context
	owner *Credentials
}

func (transport *leasedTransport) SetContext(ctx context.Context) {
	transport.mu.Lock()
	transport.ctx = ctx
	transport.mu.Unlock()
}

func (transport *leasedTransport) ClearContext() {
	transport.mu.Lock()
	transport.ctx = nil
	transport.mu.Unlock()
}

func (transport *leasedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.mu.RLock()
	ctx := transport.ctx
	transport.mu.RUnlock()
	if ctx == nil {
		_ = request.Body.Close()
		return nil, fmt.Errorf("kerberos operation requires an active lease")
	}
	options := kdc.Options{DialContext: transport.owner.options.DialContext, Hooks: transport.owner.options.Hooks, Classify: func(err error) (error, bool) {
		var reply messages.KRBError
		return err, errors.As(err, &reply) && reply.ErrorCode == errorcode.KDC_ERR_SVC_UNAVAILABLE
	}}
	if options.DialContext == nil {
		if provider, ok := transport.owner.options.KDCProvider.(interface {
			DialContext(context.Context, string, string) (net.Conn, error)
		}); ok {
			options.DialContext = provider.DialContext
		}
	}
	if provider, ok := transport.owner.options.KDCProvider.(interface {
		BeginAttempt(string, string) (func(error), bool)
	}); ok {
		options.BeginAttempt = provider.BeginAttempt
	}
	return kdc.ProxyRoundTrip(ctx, request, transport.owner.candidates, options)
}

func (owner *Credentials) candidates(ctx context.Context, realm string) ([]string, error) {
	if owner.options.KDCProvider == nil {
		return nil, fmt.Errorf("credential source has no KDC provider for uncached service tickets")
	}
	candidates, err := owner.options.KDCProvider.KDCs(ctx, realm)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("KDC provider returned no candidates")
	}
	if len(candidates) > MaxKDCs {
		return nil, ErrCapacity
	}
	result := make([]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, address := range candidates {
		host, port, err := net.SplitHostPort(address)
		number, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || number == 0 || host == "" || len(host) > 254 ||
			strings.ContainsAny(host, "/\\\x00\r\n\t @") {
			return nil, fmt.Errorf("invalid KDC provider address")
		}
		if !seen[address] {
			result = append(result, address)
			seen[address] = true
		}
	}
	return result, nil
}
