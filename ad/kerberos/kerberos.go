// Package kerberos owns bounded, in-memory keytab credentials and scoped leases.
// It neither provisions credentials nor imports discovery or LDAP.
package kerberos

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/internal/kdc"
	"github.com/otuschhoff/adbind/ad/internal/keytabfile"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	vendorkeytab "github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

var (
	ErrClosed             = errors.New("kerberos owner closed")
	ErrCapacity           = errors.New("kerberos capacity exhausted")
	ErrExpired            = credential.ErrClientExpired
	ErrAuthentication     = credential.ErrAuthentication
	ErrCredentialsChanged = errors.New("kerberos credential generation changed")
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
	Keytab      string
	Principal   string
	Realm       string
	KDCProvider KDCProvider
	DialContext func(context.Context, string, string) (net.Conn, error)
	MaxClients  int
	TTL         time.Duration
	Hooks       observe.Hooks
}

// Credentials must not be copied. File replacement retires its previous
// generation; outstanding leases still retain their resources until released.
type Credentials struct {
	mu              sync.Mutex
	options         Options
	cache           *credential.Cache
	username, realm string
	digest          [32]byte
	known, closed   bool
	generation      uint64
	lifecycle       context.Context
	stop            context.CancelFunc
	active          int
	changed         chan struct{}
}

type Lease struct {
	owner      *Credentials
	value      *credential.Lease
	generation uint64
}

// Ticket contains nonsecret metadata, never a ticket, session key or client.
type Ticket struct {
	Service string
	Realm   string
	Expires time.Time
}

// New validates configuration without reading a file or starting any work.
func New(options Options) (*Credentials, error) {
	if !filepath.IsAbs(options.Keytab) || options.Principal == "" ||
		len(options.Principal) > 1024 || strings.ContainsAny(options.Principal, "\x00\r\n\t ") ||
		options.KDCProvider == nil {
		return nil, fmt.Errorf("explicit absolute keytab, principal and KDC provider required")
	}
	username, realm := options.Principal, strings.ToUpper(options.Realm)
	if separator := strings.LastIndex(username, "@"); separator >= 0 {
		supplied := strings.ToUpper(username[separator+1:])
		if realm != "" && realm != supplied {
			return nil, fmt.Errorf("principal and configured realm disagree")
		}
		username, realm = username[:separator], supplied
	}
	if username == "" || strings.Contains(username, "@") || realm == "" || len(realm) > 254 {
		return nil, fmt.Errorf("invalid Kerberos principal or realm")
	}
	for _, character := range realm {
		if character < '!' || character > '~' || strings.ContainsRune(`/\@:`, character) {
			return nil, fmt.Errorf("invalid Kerberos realm")
		}
	}
	options.Principal, options.Realm = username+"@"+realm, realm
	cache, err := credential.NewMemoryClientCacheWithOptions(credential.ClientCacheOptions{MaxClients: options.MaxClients, TTL: options.TTL})
	if err != nil {
		return nil, err
	}
	lifecycle, stop := context.WithCancel(context.Background())
	return &Credentials{options: options, cache: cache.(*credential.Cache), username: username, realm: realm,
		lifecycle: lifecycle, stop: stop, changed: make(chan struct{})}, nil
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
	work, cancel := context.WithTimeout(ctx, kdc.RequestTimeout)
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

func fingerprint(path, principal, realm string) (*vendorkeytab.Keytab, [32]byte, error) {
	kt, err := keytabfile.Load(path)
	if err != nil {
		return nil, [32]byte{}, err
	}
	if _, err := keytabfile.SelectPrincipal(keytabfile.Metadata(kt), principal, "", realm); err != nil {
		keytabfile.Erase(kt)
		return nil, [32]byte{}, err
	}
	encoded, err := kt.Marshal()
	if err != nil {
		keytabfile.Erase(kt)
		return nil, [32]byte{}, fmt.Errorf("fingerprint keytab: %w", err)
	}
	digest := sha256.Sum256(encoded)
	clear(encoded)
	return kt, digest, nil
}

// Acquire rereads the bounded keytab to detect replacement. A cache-miss worker
// owns its own load so a canceled/coalesced caller cannot erase another's keys.
func (owner *Credentials) Acquire(ctx context.Context) (*Lease, error) {
	ctx, finish, err := owner.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	started := time.Now()
	var resultErr error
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
	readGeneration := owner.generation
	owner.mu.Unlock()
	kt, digest, err := fingerprint(owner.options.Keytab, owner.options.Principal, owner.realm)
	if err != nil {
		return nil, err
	}
	keytabfile.Erase(kt)
	owner.mu.Lock()
	if owner.closed || owner.generation != readGeneration {
		owner.mu.Unlock()
		return nil, ErrCredentialsChanged
	}
	if owner.known && owner.digest != digest {
		owner.generation++
		owner.cache.Clear()
	}
	owner.digest, owner.known = digest, true
	generation, epoch := owner.generation, owner.cache.Epoch()
	owner.mu.Unlock()
	value, _, err := owner.cache.AcquireEpoch(ctx, fmt.Sprintf("%x", digest), epoch,
		func(work context.Context) (*client.Client, *credential.Control, error) {
			kt, actual, err := fingerprint(owner.options.Keytab, owner.options.Principal, owner.realm)
			if err != nil {
				return nil, nil, err
			}
			defer keytabfile.Erase(kt)
			if actual != digest {
				return nil, nil, ErrCredentialsChanged
			}
			config := krbconfig.New()
			credential.Configure(config)
			config.LibDefaults.DefaultRealm = owner.realm
			config.Realms = []krbconfig.Realm{{Realm: owner.realm, KDC: []string{credential.ContextKDCURL}}}
			transport := &leasedTransport{owner: owner, ctx: work}
			return credential.Authenticate(owner.username, owner.realm, kt, config, transport)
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
	return &Lease{owner: owner, value: value, generation: generation}, nil
}

func (lease *Lease) Release() {
	if lease != nil && lease.value != nil {
		lease.value.Release()
	}
}

// ServiceTicket performs serialized scoped TGS work and returns only metadata.
// Release during use does not destroy that operation's retained reference.
func (lease *Lease) ServiceTicket(ctx context.Context, service string) (Ticket, error) {
	if lease == nil || lease.value == nil || ctx == nil {
		return Ticket{}, fmt.Errorf("invalid Kerberos lease operation")
	}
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
	ticket, key, _, err := credential.ServiceTicket(ctx, held, service)
	clear(key.KeyValue)
	if err != nil {
		if errors.Is(err, credential.ErrTicketCapacity) {
			err = errors.Join(ErrCapacity, err)
		}
		lease.owner.options.Hooks.Completed(ctx, "service_ticket", started, err)
		return Ticket{}, err
	}
	var result Ticket
	err = held.Use(ctx, func(value *client.Client) error {
		entries, _, err := credential.Metadata(value)
		if err != nil {
			return err
		}
		name := strings.Join(ticket.SName.NameString, "/")
		for _, entry := range entries {
			if entry.SPN == name && entry.Realm == ticket.Realm {
				result = Ticket{Service: entry.SPN, Realm: entry.Realm, Expires: entry.EndTime}
				return nil
			}
		}
		return fmt.Errorf("service ticket metadata unavailable")
	})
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
	if err := owner.cache.Close(ctx); err != nil {
		return err
	}
	for {
		owner.mu.Lock()
		active, changed := owner.active, owner.changed
		owner.mu.Unlock()
		if active == 0 {
			return nil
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
	options := kdc.Options{DialContext: transport.owner.options.DialContext, Classify: func(err error) (error, bool) {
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
