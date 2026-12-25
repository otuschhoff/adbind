// Package kerberos owns bounded, in-memory credentials and scoped leases.
// It neither provisions credentials nor imports discovery or LDAP.
package kerberos

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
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

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/internal/kdc"
	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/internal/sspi"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// Credential lifecycle and acquisition errors.
var (
	ErrClosed             = errors.New("kerberos owner closed")
	ErrCapacity           = errors.New("kerberos capacity exhausted")
	ErrExpired            = credential.ErrClientExpired
	ErrAuthentication     = credential.ErrAuthentication
	ErrCredentialsChanged = errors.New("kerberos credential generation changed")
	ErrUnavailable        = errors.New("kerberos credential source unavailable")
)

// MaxKDCs is the maximum number of candidates accepted from a KDC provider.
const MaxKDCs = 256

// KDCProvider is borrowed. Implementations must honor cancellation and return
// explicit host:port addresses. Cross-realm routing is never inferred.
type KDCProvider interface {
	KDCs(context.Context, string) ([]string, error)
}

// KDCProviderFunc adapts a function to KDCProvider.
type KDCProviderFunc func(context.Context, string) ([]string, error)

// KDCs calls the provider function to obtain addresses for realm.
func (provider KDCProviderFunc) KDCs(ctx context.Context, realm string) ([]string, error) {
	if provider == nil {
		return nil, errors.New("nil Kerberos KDC provider")
	}
	return provider(ctx, realm)
}

// Options configures a Kerberos credential owner.
type Options struct {
	Source Source
	// Nil selects automatic defaults; empty disables all methods. Lists are
	// ordered allowlists, copied at construction. Source narrows the allowlist.
	SourceMethods    []Source
	PrincipalMethods []PrincipalMethod
	Keytab           string
	CCache           string
	// CCacheWriteBack appends newly acquired service tickets on Linux to the
	// lease's FILE source or most recent successful explicit TGT destination.
	// Failures are nonfatal and reported through Hooks as ccache_write_back.
	CCacheWriteBack bool
	// Password requires SourcePassword or an explicit SourceMethods entry.
	// It is retained for on-demand TGT reacquisition until Close completes.
	Password string
	// ClientCertificate configures an in-memory X.509 client certificate and
	// signer for SourcePKINIT (mutually exclusive with ClientCertFile/ClientKeyFile).
	ClientCertificate *tls.Certificate
	// ClientCertFile and ClientKeyFile configure absolute paths to a PEM client
	// certificate chain and owner-private key for SourcePKINIT. Files are loaded
	// on demand during Acquire so New remains I/O-free and supports rotation.
	ClientCertFile string
	ClientKeyFile  string
	// PKINITTrust optionally supplies compiled trust anchors for verifying the
	// KDC certificate during PKINIT AS exchanges. When nil, system roots apply.
	PKINITTrust       *adtls.PreparedTrust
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

// Lease holds a scoped reference to authenticated credentials.
type Lease struct {
	owner      *Credentials
	value      *credential.Lease
	generation uint64
	native     *sspi.Credential
	nativeRef  *nativeReference
	password   bool
	publishMu  sync.Mutex
	ccachePath string // guarded by publishMu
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
	if options.CCacheWriteBack && !fileCCacheSupported {
		return nil, ErrCCacheUnsupported
	}
	methods, err := sourceMethods(options)
	if err != nil {
		return nil, err
	}
	options.SourceMethods = methods
	options.PrincipalMethods, err = principalMethods(options.PrincipalMethods)
	if err != nil {
		return nil, err
	}
	if srcErr := validateSourceOptions(&options); srcErr != nil {
		return nil, srcErr
	}
	username, realm, err := normalizeIdentity(options.Principal, options.Realm)
	if err != nil {
		return nil, err
	}
	if username != "" {
		options.Principal = username + "@" + realm
	}
	options.Realm = realm
	if err := validatePasswordAndCCache(&options, methods, username); err != nil {
		return nil, err
	}
	return newOwner(options, username, realm)
}

func validateSourceOptions(options *Options) error {
	if keytabErr := validateKeytabOptions(*options); keytabErr != nil {
		return keytabErr
	}
	return validatePKINITOptions(options)
}

func validatePasswordAndCCache(options *Options, methods []Source, username string) error {
	if slices.Contains(methods, SourcePassword) && (options.Password == "" || username == "" || options.KDCProvider == nil) {
		return errors.New("password credentials require a password, explicit principal and KDC provider")
	}
	if !slices.Contains(methods, SourcePassword) {
		options.Password = ""
	}
	if slices.Contains(methods, SourceCCache) && options.CCache != "" {
		if _, err := cachePath(options.CCache); err != nil {
			return err
		}
	}
	return nil
}

func validateKeytabOptions(options Options) error {
	if !slices.Contains(options.SourceMethods, SourceKeytab) {
		return nil
	}
	if options.Keytab != "" && !filepath.IsAbs(options.Keytab) {
		return errors.New("absolute keytab path required")
	}
	if options.Source == SourceKeytab && options.KDCProvider == nil {
		return errors.New("KDC provider required for keytab credentials")
	}
	return nil
}

func validatePKINITOptions(options *Options) error {
	if !slices.Contains(options.SourceMethods, SourcePKINIT) {
		return nil
	}
	if options.KDCProvider == nil {
		return errors.New("KDC provider required for PKINIT credentials")
	}
	if options.PKINITTrust != nil && options.PKINITTrust.HasCustomPolicy() {
		return errors.New("PKINITTrust supports root anchors only; CA selectors, expiry grace, and unverifiable-issuer exceptions are unsupported for PKINIT")
	}
	hasMem := options.ClientCertificate != nil
	hasFiles := options.ClientCertFile != "" || options.ClientKeyFile != ""
	if hasMem == hasFiles {
		return errors.New("PKINIT requires either ClientCertificate or ClientCertFile and ClientKeyFile")
	}
	if hasFiles {
		return validatePKINITFiles(options.ClientCertFile, options.ClientKeyFile)
	}
	cloned, err := adtls.CloneClientCertificate(options.ClientCertificate)
	if err != nil {
		return fmt.Errorf("prepare PKINIT client certificate: %w", err)
	}
	if valErr := adtls.ValidateClientCertificate(cloned, adtls.ClientCertPKINIT, time.Time{}); valErr != nil {
		return fmt.Errorf("validate PKINIT client certificate: %w", valErr)
	}
	options.ClientCertificate = cloned
	return nil
}

func validatePKINITFiles(certFile, keyFile string) error {
	if certFile == "" || keyFile == "" {
		return errors.New("PKINIT requires both ClientCertFile and ClientKeyFile")
	}
	if !filepath.IsAbs(certFile) || !filepath.IsAbs(keyFile) {
		return errors.New("PKINIT requires absolute ClientCertFile and ClientKeyFile paths")
	}
	return nil
}

func newOwner(options Options, username, realm string) (*Credentials, error) {
	if options.Hooks.Component() == "" {
		options.Hooks = options.Hooks.WithComponent("kerberos")
	}
	cache, err := credential.NewMemoryClientCacheWithOptions(credential.ClientCacheOptions{MaxClients: options.MaxClients, TTL: options.TTL})
	if err != nil {
		return nil, fmt.Errorf("create Kerberos credential cache: %w", err)
	}
	lifecycle, stop := context.WithCancel(context.Background())
	concrete := cache.(*credential.Cache) //nolint:forcetypeassert // The in-memory factory always returns *credential.Cache on success.
	return &Credentials{
		options: options, cache: concrete, username: username, realm: realm,
		lifecycle: lifecycle, stop: stop, changed: make(chan struct{}),
		selection: flight.New(options.Hooks), discovering: make(chan struct{}, 1),
	}, nil
}

// Acquire obtains a scoped authenticated lease. File sources are reread to detect
// replacement; password sources reacquire a TGT on demand after cache expiry.
//
//nolint:nonamedreturns // Preserve the frozen public SDK declaration.
func (owner *Credentials) Acquire(ctx context.Context) (result *Lease, resultErr error) {
	if owner == nil {
		return nil, errors.New("kerberos credentials owner is nil")
	}
	ctx, observed := owner.options.Hooks.StartOperation(ctx, "credential_acquire")
	defer func() { observed(kerberosObserveError(resultErr)) }()
	ctx, finish, err := owner.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	started := time.Now()
	defer func() {
		owner.options.Hooks.Completed(ctx, "credential_acquire", started, kerberosObserveError(resultErr))
	}()
	lease, err := owner.acquire(ctx)
	resultErr = err
	return lease, err
}

// Close cancels operations, retires cached state and waits for all leases.
// The caller must release leases; a later Close may finish a timed-out drain.
func (owner *Credentials) Close(ctx context.Context) error {
	if owner == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("kerberos cleanup context is nil")
	}
	owner.mu.Lock()
	owner.closed = true
	if owner.stop != nil {
		owner.stop()
	}
	owner.mu.Unlock()
	var cacheErr error
	if owner.cache != nil {
		cacheErr = owner.cache.Close(ctx)
	}
	if err := errors.Join(owner.selection.Close(ctx), cacheErr); err != nil {
		return err
	}
	for {
		owner.mu.Lock()
		active, changed := owner.active+owner.nativeActive, owner.changed
		pending := make(map[*nativeReference]func() error, len(owner.nativeFailed))
		maps.Copy(pending, owner.nativeFailed)
		owner.mu.Unlock()
		if active == 0 {
			owner.mu.Lock()
			owner.options.Password = ""
			owner.mu.Unlock()
			return nil
		}
		if len(pending) != 0 {
			if err := retryNativeCleanups(ctx, pending); err != nil {
				return err
			}
			continue
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("drain Kerberos credential operations: %w", ctx.Err())
		}
	}
}

func (owner *Credentials) begin(ctx context.Context) (context.Context, func(), error) {
	if ctx == nil {
		return nil, nil, errors.New("kerberos context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("start Kerberos operation: %w", err)
	}
	if owner == nil || owner.lifecycle == nil {
		return nil, nil, errors.New("kerberos credentials owner is not initialized")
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
		if owner.closed {
			close(owner.changed)
			owner.changed = make(chan struct{})
		}
		owner.mu.Unlock()
	}, nil
}

func (owner *Credentials) acquire(ctx context.Context) (*Lease, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("acquire Kerberos credentials: %w", err)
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
	_, err, _ := owner.selection.Do(ctx, "initial_credentials", owner.selectSource)
	if err != nil {
		return nil, fmt.Errorf("select Kerberos credential source: %w", err)
	}
	owner.mu.Lock()
	source, path = owner.source, owner.path
	owner.mu.Unlock()
	return owner.acquireSource(ctx, source, path)
}

func (owner *Credentials) selectSource(work context.Context) (any, error) {
	work, finish, err := owner.begin(work)
	if err != nil {
		return nil, err
	}
	defer finish()
	select {
	case owner.discovering <- struct{}{}:
	case <-work.Done():
		return nil, fmt.Errorf("wait for Kerberos source discovery: %w", work.Err())
	}
	defer func() { <-owner.discovering }()
	owner.mu.Lock()
	pinned := owner.selected
	owner.mu.Unlock()
	if pinned {
		return struct{}{}, nil
	}
	lease, err := owner.discoverSource(work)
	if lease == nil {
		return struct{}{}, err
	}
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
	return nil, err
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
			return nil, fmt.Errorf("discover Kerberos credential source: %w", err)
		}
		started := time.Now()
		sourceCtx, observed := owner.options.Hooks.StartOperation(ctx, "credential_source")
		lease, path, err := owner.trySource(sourceCtx, source, environment)
		attempts = owner.recordSourceAttempt(source, path, lease, err, attempts)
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
			// Preserve owner lifecycle cancellation if Close() closed the cache
			// before the async context.AfterFunc propagated cancel() to ctx.
			if errors.Is(err, ErrClosed) && owner.lifecycle != nil && owner.lifecycle.Err() != nil {
				return nil, errors.Join(err, owner.lifecycle.Err())
			}
			return nil, errors.Join(err, ctx.Err())
		}
		causes = append(causes, fmt.Errorf("%s credential source: %w", source, err))
	}
	return nil, errors.Join(append([]error{fmt.Errorf("%w: no enabled credential source succeeded", ErrUnavailable)}, causes...)...)
}

func (owner *Credentials) trySource(ctx context.Context, source Source, environment string) (*Lease, string, error) {
	path, err := sourcePath(source, owner.options, environment)
	if err != nil {
		return nil, path, err
	}
	lease, err := owner.acquireSource(ctx, source, path)
	return lease, path, err
}

func (owner *Credentials) recordSourceAttempt(source Source, path string, lease *Lease, err error, attempts []SourceAttempt) []SourceAttempt {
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
	return attempts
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
	generation, epoch, err := owner.admitSnapshot(readGeneration, digest, identity)
	if err != nil {
		return nil, err
	}
	value, _, err := owner.cache.AcquireEpoch(ctx, hex.EncodeToString(digest[:]), epoch,
		func(work context.Context) (*client.Client, *credential.Control, error) {
			work = observe.WithScope(work, observe.ScopeFromContext(ctx))
			snapshot, loadErr := loadSource(work, source, path, options)
			if loadErr != nil {
				return nil, nil, loadErr
			}
			defer snapshot.erase()
			if snapshot.digest != digest || snapshot.identity != identity {
				return nil, nil, ErrCredentialsChanged
			}
			return owner.sourceClient(work, source, snapshot, options.Password)
		})
	if err != nil {
		if errors.Is(err, credential.ErrClientCapacity) {
			return nil, errors.Join(ErrCapacity, err)
		}
		return nil, fmt.Errorf("acquire cached Kerberos client: %w", err)
	}
	owner.mu.Lock()
	current := !owner.closed && owner.generation == generation
	owner.mu.Unlock()
	if !current {
		value.Release()
		return nil, ErrCredentialsChanged
	}
	return &Lease{
		owner: owner, value: value, generation: generation, password: source == SourcePassword,
		principals: principals, ccachePath: fileTicketPath(source, path),
	}, nil
}

func fileTicketPath(source Source, path string) string {
	if source == SourceCCache && fileCCacheSupported {
		return path
	}
	return ""
}

func (owner *Credentials) admitSnapshot(readGeneration uint64, digest [32]byte, identity Identity) (uint64, uint64, error) {
	owner.mu.Lock()
	if owner.closed || owner.generation != readGeneration {
		owner.mu.Unlock()
		return 0, 0, ErrCredentialsChanged
	}
	if owner.known && owner.digest != digest {
		owner.generation++
		owner.cache.Clear()
	}
	if owner.identityKnown && (owner.username+"@"+owner.realm != identity.Principal) {
		owner.mu.Unlock()
		return 0, 0, ErrCredentialsChanged
	}
	owner.username = strings.TrimSuffix(identity.Principal, "@"+identity.Realm)
	owner.realm = identity.Realm
	owner.identityKnown = true
	owner.digest, owner.known = digest, true
	generation, epoch := owner.generation, owner.cache.Epoch()
	owner.mu.Unlock()
	return generation, epoch, nil
}

func (owner *Credentials) sourceClient(
	ctx context.Context,
	source Source,
	snapshot *fileSnapshot,
	password string,
) (*client.Client, *credential.Control, error) {
	identity := snapshot.identity
	config := krbconfig.New()
	credential.Configure(config)
	config.LibDefaults.DefaultRealm = identity.Realm
	config.Realms = []krbconfig.Realm{{Realm: identity.Realm, KDC: []string{credential.ContextKDCURL}}}
	transport := &leasedTransport{owner: owner, ctx: ctx}
	if source == SourceCCache {
		value, control, err := credential.FromExternal(snapshot.cache, config, transport)
		if err != nil {
			return value, control, fmt.Errorf("import Kerberos ccache: %w", err)
		}
		snapshot.cache = nil
		return value, control, nil
	}
	username := strings.TrimSuffix(identity.Principal, "@"+identity.Realm)
	if source == SourcePassword {
		value, control, err := credential.AuthenticatePassword(username, identity.Realm, password, config, transport)
		if err != nil {
			return value, control, fmt.Errorf("authenticate Kerberos password: %w", err)
		}
		return value, control, nil
	}
	if source == SourcePKINIT {
		var anchors *x509.CertPool
		if owner.options.PKINITTrust != nil {
			anchors = owner.options.PKINITTrust.CertPool()
		}
		value, control, err := credential.AuthenticatePKINIT(username, identity.Realm, snapshot.pkinitCert, anchors, config, transport)
		if err != nil {
			return value, control, fmt.Errorf("authenticate Kerberos PKINIT: %w", err)
		}
		return value, control, nil
	}
	value, control, err := credential.Authenticate(username, identity.Realm, snapshot.keytab, config, transport)
	if err != nil {
		return value, control, fmt.Errorf("authenticate Kerberos keytab: %w", err)
	}
	return value, control, nil
}

// Release drops the lease's reference without interrupting retained operations.
func (lease *Lease) Release() {
	_ = lease.release()
}

func (lease *Lease) release() error {
	if lease == nil {
		return nil
	}
	lease.publishMu.Lock()
	lease.released.Store(true)
	lease.publishMu.Unlock()
	var err error
	if lease.native != nil {
		err = lease.native.Close()
		lease.nativeRef.release(err)
	}
	if lease.value != nil {
		lease.value.Release()
	}
	if err != nil {
		return fmt.Errorf("release native Kerberos lease: %w", err)
	}
	return nil
}

// ServiceTicket performs serialized scoped TGS work and returns only metadata.
// Release during use does not destroy that operation's retained reference.
//
//nolint:nonamedreturns // Preserve the frozen public SDK declaration.
func (lease *Lease) ServiceTicket(ctx context.Context, service string) (answer Ticket, resultErr error) {
	if lease != nil && lease.native != nil {
		return lease.nativeServiceTicket(ctx, service)
	}
	if lease == nil || lease.value == nil || ctx == nil {
		return Ticket{}, errors.New("invalid Kerberos lease operation")
	}
	ctx, observed := lease.owner.options.Hooks.StartOperation(ctx, "service_ticket")
	defer func() { observed(kerberosObserveError(resultErr)) }()
	ctx, finish, err := lease.owner.begin(ctx)
	if err != nil {
		return Ticket{}, err
	}
	defer finish()
	held, err := lease.value.Retain()
	if err != nil {
		return Ticket{}, fmt.Errorf("retain Kerberos credential lease: %w", err)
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
	ticket, key, _, details, err := lease.softwareServiceTicket(ctx, held, service)
	defer clear(key.KeyValue)
	if err != nil {
		if errors.Is(err, credential.ErrTicketCapacity) {
			err = errors.Join(ErrCapacity, err)
		}
		lease.owner.options.Hooks.Completed(ctx, "service_ticket", started, kerberosObserveError(err))
		return Ticket{}, err
	}
	metadata := softwareTicketMetadata(ticket, key, details)
	result := Ticket{Service: metadata.Service.Value, Realm: metadata.Realm.Value, Expires: metadata.EndTime.Value, metadata: metadata}
	lease.owner.options.Hooks.Completed(ctx, "service_ticket", started, nil)
	return result, err
}

func retryNativeCleanups(ctx context.Context, pending map[*nativeReference]func() error) error {
	for ref, cleanup := range pending {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("retry native Kerberos cleanup: %w", err)
		}
		err := cleanup()
		ref.release(err)
		if err != nil {
			return err
		}
	}
	return nil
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
		return nil, errors.New("kerberos operation requires an active lease")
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
	resp, err := kdc.ProxyRoundTrip(ctx, request, transport.owner.candidates, options)
	if err != nil {
		return nil, fmt.Errorf("exchange KDC proxy request: %w", err)
	}
	return resp, nil
}

func (owner *Credentials) candidates(ctx context.Context, realm string) ([]string, error) {
	if owner.options.KDCProvider == nil {
		return nil, errors.New("credential source has no KDC provider for uncached service tickets")
	}
	candidates, err := owner.options.KDCProvider.KDCs(ctx, realm)
	if err != nil {
		return nil, fmt.Errorf("resolve KDC candidates: %w", err)
	}
	if len(candidates) == 0 {
		return nil, errors.New("KDC provider returned no candidates")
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
			return nil, errors.New("invalid KDC provider address")
		}
		if !seen[address] {
			result = append(result, address)
			seen[address] = true
		}
	}
	return result, nil
}
