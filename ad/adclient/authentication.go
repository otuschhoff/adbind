package adclient

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/ad/internal/krbidentity"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

var (
	// ErrAuthenticationInvalidated indicates that the lease's generation is no longer valid.
	ErrAuthenticationInvalidated = errors.New("AD authentication invalidated")
	// ErrIdentityMismatch indicates that the lease identity does not match the client.
	ErrIdentityMismatch = errors.New("AD authentication identity mismatch")
)

// AuthenticationIdentity is nonsecret, immutable per lease. Principal is fully
// qualified; Realm is explicit. Generation must be nonzero, strictly increase
// when replaced, and never be reused for
// replaced material, expiry/lock recovery or policy changes within this owner.
type AuthenticationIdentity struct {
	Principal, Realm string
	Generation       uint64
}

// Authenticator is a borrowed application authorization/authentication broker.
// Acquire authorizes EVERY facade operation, including already-bound sessions
// and Refresh, before discovery or connection work. It must honor ctx, be
// concurrent-safe and not reenter this client. An error must not return a lease.
// Close never closes this broker. Reporting-only DiscoveryInventory is exempt.
type Authenticator interface {
	Acquire(context.Context) (AuthenticationLease, error)
}

// AuthenticationLease authorizes one operation; Release runs exactly once after
// its protocol work/hooks drain. All methods must be prompt and must not reenter
// or close this client. Identity and Context must be immutable.
// Context is a mandatory cancellable generation-validity context, NOT the
// individual request context. Cancel it before replacing/expiring/locking the
// generation, and deny Acquire while locked. The SDK borrows it, never cancels it.
//
// NewSecurityContext receives the SDK-selected exact LDAP SPN and verified TLS
// state (nil for gss_seal). It must use the declared identity, enforce mutual
// authentication/options and TLS channel binding where supported, and return a
// scoped opaque context independently retained until DeleteSecContext. Session
// ownership outlives this operation's Release and request-context cancellation;
// established contexts must use generation validity, not that request's lifetime.
// No raw clients/keys are exposed.
// The broker is a trusted authentication implementation, not an untrusted plugin.
type AuthenticationLease interface {
	Identity() (AuthenticationIdentity, error)
	Context() context.Context
	NewSecurityContext(context.Context, string, *tls.ConnectionState) (adldap.SecurityContext, error)
	Release()
}

type authenticationKey struct{}

type operationAuthentication struct {
	lease     AuthenticationLease
	identity  AuthenticationIdentity
	validity  context.Context
	contextMu sync.Mutex
}

func (client *Client) acceptAuthentication(auth *operationAuthentication) error {
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return ErrClosed
	}
	if auth.identity.Generation < client.lastIdentity.Generation ||
		(auth.identity.Generation == client.lastIdentity.Generation &&
			(auth.identity != client.lastIdentity || client.lastValidity != nil && client.lastValidity.Err() != nil)) {
		return ErrAuthenticationInvalidated
	}
	client.lastIdentity, client.lastValidity = auth.identity, auth.validity
	return nil
}

func (auth *operationAuthentication) err() error {
	if err := auth.validity.Err(); err != nil {
		return errors.Join(ErrAuthenticationInvalidated, err, context.Cause(auth.validity))
	}
	return nil
}

func (client *Client) acquireAuthentication(ctx context.Context) (*operationAuthentication, bool, error) {
	if client.options.Authentication == nil {
		return nil, false, nil
	}
	lease, err := client.options.Authentication.Acquire(ctx)
	if err != nil {
		if lease != nil {
			lease.Release()
		}
		return nil, false, err //nolint:wrapcheck // Preserve the broker's exact acquisition error.
	}
	if lease == nil {
		return nil, false, errors.New("authentication broker returned no lease")
	}
	valid := false
	defer func() {
		if !valid {
			lease.Release()
		}
	}()
	value, err := lease.Identity()
	if err != nil {
		return nil, false, err //nolint:wrapcheck // Preserve the lease's exact identity error.
	}
	user, realm, err := krbidentity.Normalize(value.Principal, value.Realm)
	if err != nil || user == "" || !strings.Contains(value.Principal, "@") || value.Realm == "" || value.Generation == 0 ||
		realm != client.options.Realm || (client.options.Principal != "" && user+"@"+realm != client.options.Principal) {
		return nil, false, errors.Join(ErrIdentityMismatch, err)
	}
	value.Principal, value.Realm = user+"@"+realm, realm
	validity := lease.Context()
	if validity == nil || validity.Done() == nil {
		return nil, false, errors.New("authentication lease requires a cancellable generation context")
	}
	auth := &operationAuthentication{lease: lease, identity: value, validity: validity}
	if err := auth.err(); err != nil {
		return nil, false, err
	}
	valid = true
	return auth, true, nil
}

type operationBinder struct{ realm string }

func (binder operationBinder) SPN(host string) (string, error) {
	return krbidentity.LDAPService(host, binder.realm) //nolint:wrapcheck // Preserve the existing SPN validation error.
}

//nolint:ireturn // Implements the LDAP binder contract.
func (binder operationBinder) NewContext(ctx context.Context, host string, state *tls.ConnectionState) (adldap.SecurityContext, error) {
	auth, _ := ctx.Value(authenticationKey{}).(*operationAuthentication)
	if auth == nil {
		return nil, errors.New("operation authentication lease required")
	}
	if err := auth.err(); err != nil {
		return nil, err
	}
	spn, err := binder.SPN(host)
	if err != nil {
		return nil, err
	}
	auth.contextMu.Lock()
	defer auth.contextMu.Unlock()
	if validityErr := errors.Join(auth.err(), ctx.Err()); validityErr != nil {
		return nil, validityErr
	}
	security, err := auth.lease.NewSecurityContext(ctx, spn, state)
	return security, errors.Join(err, auth.err(), ctx.Err())
}
