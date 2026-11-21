package kerberos

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

// BorrowedOptions describes an already admitted broker identity. Exactly one
// of Cache or Native must be supplied. Native explicitly selects current-user
// SSPI, constrained by Principal and Realm, never another credential source.
// The caller remains responsible for authorization and generation validity.
type BorrowedOptions struct {
	Cache       *credentials.CCache
	Native      bool
	Principal   string
	Realm       string
	ClockOffset time.Duration
	KDCProvider KDCProvider
	DialContext func(context.Context, string, string) (net.Conn, error)
}

// NewBorrowedSecurityContext copies admitted ticket material into a scoped owner
// and transfers that owner to the returned context. Deletion joins and destroys
// it. It never reads credential files, prompts, renews/persists the supplied
// cache, or falls back to another source. KDC work uses only the explicit
// provider/dialer and the caller's context. Callers must not mutate Cache during
// this call; subsequent mutation cannot affect the returned context.
//
//nolint:ireturn // The public API keeps the software and native contexts opaque.
func NewBorrowedSecurityContext(ctx context.Context, options BorrowedOptions, service string, state *tls.ConnectionState) (SecurityContext, error) {
	if ctx == nil {
		return nil, errors.New("borrowed context requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the caller's cancellation sentinel.
	}
	username, realm, err := normalizeIdentity(options.Principal, options.Realm)
	if err != nil || username == "" || realm == "" || (options.Cache != nil) == options.Native || options.Native && options.ClockOffset != 0 {
		return nil, errors.New("borrowed context requires one explicit cache/native source and identity")
	}
	config := Options{
		Principal: username + "@" + realm, Realm: realm, MaxClients: 1,
		KDCProvider: options.KDCProvider, DialContext: options.DialContext,
	}
	var value *borrowedContext
	if options.Native {
		value, err = newBorrowedNativeContext(ctx, config, service, state)
	} else {
		value, err = newBorrowedCacheContext(ctx, options, config, username, realm, service, state)
	}
	if err != nil {
		return nil, err
	}
	return value, nil
}

func newBorrowedNativeContext(ctx context.Context, config Options, service string, state *tls.ConnectionState) (*borrowedContext, error) {
	config.Source = SourceSSPI
	config.SourceMethods = []Source{SourceSSPI}
	owner, err := New(config)
	if err != nil {
		return nil, err
	}
	lease, err := owner.Acquire(ctx)
	if err != nil {
		return nil, errors.Join(err, owner.Close(context.Background()))
	}
	return finishBorrowedContext(ctx, owner, lease, service, state)
}

func newBorrowedCacheContext(ctx context.Context, options BorrowedOptions, config Options, username, realm, service string, state *tls.ConnectionState) (*borrowedContext, error) {
	body, encodeErr := options.Cache.Marshal()
	if encodeErr != nil {
		return nil, errors.New("borrowed cache could not be copied")
	}
	defer clear(body)
	if len(body) > 16<<20 {
		return nil, ErrCapacity
	}
	snapshot := new(credentials.CCache)
	if decodeErr := snapshot.Unmarshal(body); decodeErr != nil {
		credential.EraseCredentialExport(snapshot)
		return nil, errors.New("borrowed cache could not be copied")
	}
	var transferred atomic.Bool
	defer func() {
		if !transferred.Load() {
			credential.EraseCredentialExport(snapshot)
		}
	}()
	if snapshot.GetClientPrincipalName().PrincipalNameString() != username ||
		!strings.EqualFold(snapshot.GetClientRealm(), realm) {
		return nil, errors.New("borrowed cache does not match the admitted identity")
	}
	snapshot.SetKDCTimeOffset(options.ClockOffset)
	owner, err := newOwner(config, username, realm)
	if err != nil {
		return nil, err
	}
	value, _, err := owner.cache.AcquireEpoch(ctx, "borrowed", owner.cache.Epoch(),
		func(work context.Context) (*client.Client, *credential.Control, error) {
			configuration := krbconfig.New()
			credential.Configure(configuration)
			configuration.LibDefaults.DefaultRealm = realm
			configuration.Realms = []krbconfig.Realm{{Realm: realm, KDC: []string{credential.ContextKDCURL}}}
			transport := &leasedTransport{owner: owner, ctx: work}
			result, control, importErr := credential.FromExternal(snapshot, configuration, transport)
			transferred.Store(importErr == nil)
			return result, control, importErr //nolint:wrapcheck // Preserve the cache import error in the acquisition result.
		})
	if err != nil {
		return nil, errors.Join(err, owner.Close(context.Background()))
	}
	lease := &Lease{owner: owner, value: value, generation: owner.generation}
	return finishBorrowedContext(ctx, owner, lease, service, state)
}

func finishBorrowedContext(ctx context.Context, owner *Credentials, lease *Lease, service string, state *tls.ConnectionState) (*borrowedContext, error) {
	value, err := lease.NewSecurityContextWithTLS(ctx, service, state)
	lease.Release()
	if err != nil {
		return nil, errors.Join(err, owner.Close(context.Background()))
	}
	return &borrowedContext{SecurityContext: value, owner: owner}, nil
}

type borrowedContext struct {
	SecurityContext
	owner  *Credentials
	mu     sync.Mutex
	closed bool
}

func (value *borrowedContext) TicketMetadata() TicketMetadata {
	return SecurityContextTicketMetadata(value.SecurityContext)
}

func (value *borrowedContext) DeleteSecContext() error {
	value.mu.Lock()
	defer value.mu.Unlock()
	if value.closed {
		return nil
	}
	err := value.SecurityContext.DeleteSecContext()
	err = errors.Join(err, value.owner.Close(context.Background()))
	if err == nil {
		value.closed = true
	}
	return err
}
