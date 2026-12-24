package adclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/ad/internal/krbidentity"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

// FixedLeaseAuthenticator adapts a single already-acquired [*kerberos.Lease]
// into an [Authenticator] with a fixed generation (1). It never re-reads
// credential files, acquires new TGTs, or switches principals across pinned
// clients. The caller retains ownership of lease and must cancel validity
// before releasing lease.
type FixedLeaseAuthenticator struct {
	validity context.Context
	lease    *kerberos.Lease
	identity AuthenticationIdentity
}

var _ Authenticator = (*FixedLeaseAuthenticator)(nil)

// NewFixedLeaseAuthenticator constructs a [FixedLeaseAuthenticator] backed by
// an already-acquired Kerberos lease and a mandatory cancellable generation
// validity context.
func NewFixedLeaseAuthenticator(validity context.Context, lease *kerberos.Lease) (*FixedLeaseAuthenticator, error) {
	if validity == nil || validity.Done() == nil {
		return nil, errors.New("fixed-lease authenticator requires a cancellable validity context")
	}
	if lease == nil {
		return nil, errors.New("fixed-lease authenticator requires a non-nil Kerberos lease")
	}
	if err := validity.Err(); err != nil {
		return nil, errors.Join(ErrAuthenticationInvalidated, err, context.Cause(validity))
	}
	id, err := lease.Identity()
	if err != nil {
		return nil, fmt.Errorf("read Kerberos lease identity: %w", err)
	}
	user, realm, err := krbidentity.Normalize(id.Principal, id.Realm)
	if err != nil || user == "" || realm == "" || !strings.Contains(id.Principal, "@") {
		return nil, errors.Join(ErrIdentityMismatch, err)
	}
	return &FixedLeaseAuthenticator{
		validity: validity,
		lease:    lease,
		identity: AuthenticationIdentity{
			Principal:  user + "@" + realm,
			Realm:      realm,
			Generation: 1,
		},
	}, nil
}

// Acquire authorizes one operation using the fixed Kerberos lease if validity
// has not been canceled.
//
//nolint:ireturn // Implements the Authenticator interface contract.
func (auth *FixedLeaseAuthenticator) Acquire(ctx context.Context) (AuthenticationLease, error) {
	if auth == nil {
		return nil, errors.New("fixed-lease authenticator is nil")
	}
	if ctx == nil {
		return nil, errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("acquire fixed-lease authentication: %w", err)
	}
	if err := auth.validity.Err(); err != nil {
		return nil, errors.Join(ErrAuthenticationInvalidated, err, context.Cause(auth.validity))
	}
	return fixedLeaseHandle{auth: auth}, nil
}

// Identity returns the immutable principal, realm, and fixed generation.
func (auth *FixedLeaseAuthenticator) Identity() AuthenticationIdentity {
	if auth == nil {
		return AuthenticationIdentity{}
	}
	return auth.identity
}

type fixedLeaseHandle struct {
	auth *FixedLeaseAuthenticator
}

func (handle fixedLeaseHandle) Identity() (AuthenticationIdentity, error) {
	return handle.auth.identity, nil
}

func (handle fixedLeaseHandle) Context() context.Context {
	return handle.auth.validity
}

//nolint:ireturn // Implements the AuthenticationLease interface contract.
func (handle fixedLeaseHandle) NewSecurityContext(
	ctx context.Context,
	spn string,
	state *tls.ConnectionState,
) (adldap.SecurityContext, error) {
	if err := handle.auth.validity.Err(); err != nil {
		return nil, errors.Join(ErrAuthenticationInvalidated, err, context.Cause(handle.auth.validity))
	}
	sc, err := handle.auth.lease.NewSecurityContextWithTLS(ctx, spn, state)
	if err != nil {
		return nil, fmt.Errorf("create fixed-lease security context: %w", err)
	}
	return &fixedSecurityContext{SecurityContext: sc}, nil
}

func (fixedLeaseHandle) Release() {}

type fixedSecurityContext struct {
	kerberos.SecurityContext
}

func (*fixedSecurityContext) ConfirmBind() error { return nil }
