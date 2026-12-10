package adtest

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"

	"github.com/otuschhoff/adbind/ad/adclient"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

const testSealLimit = 65536

// Binder is a synthetic [adldap.Binder] that completes the 3-step SASL GSSAPI
// handshake expected by [adldap.Client] against an [adtest.Server].
type Binder struct {
	realm string
}

var _ adldap.Binder = (*Binder)(nil)

// NewBinder returns a synthetic [adldap.Binder] for realm.
func NewBinder(realm string) *Binder {
	return &Binder{realm: strings.ToUpper(strings.TrimSpace(realm))}
}

// SPN returns "ldap/<host>@<REALM>".
func (b *Binder) SPN(host string) (string, error) {
	return "ldap/" + host + "@" + b.realm, nil
}

// NewContext returns a synthetic security context matching [Server]'s default
// SASL GSSAPI bind flow.
//
//nolint:ireturn // Implements adldap.Binder.
func (*Binder) NewContext(context.Context, string, *tls.ConnectionState) (adldap.SecurityContext, error) {
	return &syntheticSecCtx{}, nil
}

// Authenticator is a synthetic [adclient.Authenticator] for tests using
// [adclient.New] or [adclient.Client.WithSingleUseRace] against [Server].
type Authenticator struct {
	validity context.Context
	identity adclient.AuthenticationIdentity
}

var _ adclient.Authenticator = (*Authenticator)(nil)

// NewAuthenticator returns a synthetic [adclient.Authenticator] backed by a
// cancellable validity context and fixed generation 1.
func NewAuthenticator(validity context.Context, principal, realm string) (*Authenticator, error) {
	if validity == nil || validity.Done() == nil {
		return nil, errors.New("adtest authenticator requires a cancellable validity context")
	}
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if principal == "" || realm == "" {
		return nil, errors.New("adtest authenticator requires principal and realm")
	}
	return &Authenticator{
		validity: validity,
		identity: adclient.AuthenticationIdentity{
			Principal:  principal,
			Realm:      realm,
			Generation: 1,
		},
	}, nil
}

// Acquire authorizes one test operation unless validity has been canceled.
//
//nolint:ireturn // Implements adclient.Authenticator.
func (a *Authenticator) Acquire(ctx context.Context) (adclient.AuthenticationLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve caller context error.
	}
	if err := a.validity.Err(); err != nil {
		return nil, errors.Join(adclient.ErrAuthenticationInvalidated, err)
	}
	return syntheticLease{auth: a}, nil
}

type syntheticLease struct {
	auth *Authenticator
}

func (l syntheticLease) Identity() (adclient.AuthenticationIdentity, error) {
	return l.auth.identity, nil
}

func (l syntheticLease) Context() context.Context {
	return l.auth.validity
}

//nolint:ireturn // Implements adclient.AuthenticationLease.
func (l syntheticLease) NewSecurityContext(context.Context, string, *tls.ConnectionState) (adldap.SecurityContext, error) {
	if err := l.auth.validity.Err(); err != nil {
		return nil, errors.Join(adclient.ErrAuthenticationInvalidated, err)
	}
	return &syntheticSecCtx{}, nil
}

func (syntheticLease) Release() {}

type syntheticSecCtx struct {
	step int
}

func (c *syntheticSecCtx) InitSecContext(spn string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(spn, input, nil)
}

func (c *syntheticSecCtx) InitSecContextWithOptions(_ string, input []byte, _ []int) ([]byte, bool, error) {
	c.step++
	if c.step == 1 && len(input) == 0 {
		return []byte("init"), true, nil
	}
	if c.step == 2 && string(input) == "mutual" {
		return nil, false, nil
	}
	return nil, false, errors.New("unexpected synthetic GSSAPI continuation")
}

func (*syntheticSecCtx) NegotiateSaslAuth(input []byte, _ string) ([]byte, error) {
	if string(input) != "layers" {
		return nil, errors.New("unexpected synthetic SASL offer")
	}
	return []byte("selected"), nil
}

func (*syntheticSecCtx) RequireConfidentiality() error { return nil }
func (*syntheticSecCtx) SealLimits() (int, int, error) { return testSealLimit, testSealLimit, nil }
func (*syntheticSecCtx) Wrap(b []byte) ([]byte, error) { return b, nil }
func (*syntheticSecCtx) Unwrap(b []byte) ([]byte, error) {
	return b, nil
}
func (*syntheticSecCtx) DeleteSecContext() error { return nil }
func (*syntheticSecCtx) ConfirmBind() error      { return nil }
