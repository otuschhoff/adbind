// Package gssapi adapts borrowed Kerberos credentials to LDAP authentication.
package gssapi

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"

	"github.com/otuschhoff/adbind/ad/internal/krbidentity"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

// Binder creates LDAP security contexts from a borrowed Kerberos credential owner.
type Binder struct {
	credentials *kerberos.Credentials
	realm       string
}

var _ adldap.Binder = (*Binder)(nil)

// New borrows the credential owner and never closes it.
func New(credentials *kerberos.Credentials, realm string) (*Binder, error) {
	if credentials == nil || strings.TrimSpace(realm) != realm || strings.ContainsAny(realm, "/@\\\x00\r\n\t ") {
		return nil, errors.New("credential owner and valid optional Kerberos realm required")
	}
	return &Binder{credentials: credentials, realm: strings.ToUpper(realm)}, nil
}

// SPN returns the LDAP service principal for host without acquiring credentials.
func (binder *Binder) SPN(host string) (string, error) {
	return krbidentity.LDAPService(host, binder.realm) //nolint:wrapcheck // Preserve the service principal validation error.
}

type security struct{ kerberos.SecurityContext }

func (*security) ConfirmBind() error { return nil }

// NewContext acquires a credential lease and creates a security context for the
// LDAP session to own. If state is non-nil, it provides TLS channel binding.
//
//nolint:ireturn // The LDAP binder interface requires this return type.
func (binder *Binder) NewContext(ctx context.Context, host string, state *tls.ConnectionState) (adldap.SecurityContext, error) {
	spn, err := binder.SPN(host)
	if err != nil {
		return nil, err
	}
	lease, err := binder.credentials.Acquire(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve credential acquisition and cancellation errors.
	}
	defer lease.Release()
	identity, err := lease.Identity()
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the credential owner's lease error.
	}
	if binder.realm != "" && binder.realm != identity.Realm {
		return nil, errors.New("LDAP and credential source realms differ")
	}
	if binder.realm == "" {
		spn += "@" + identity.Realm
	}
	value, err := lease.NewSecurityContextWithTLS(ctx, spn, state)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the underlying Kerberos or channel binding error.
	}
	return &security{value}, nil
}
