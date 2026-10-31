// Package gssapi adapts borrowed Kerberos credentials to LDAP authentication.
package gssapi

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

type Binder struct {
	credentials *kerberos.Credentials
	realm       string
}

// New borrows the credential owner and never closes it.
func New(credentials *kerberos.Credentials, realm string) (*Binder, error) {
	if credentials == nil || strings.TrimSpace(realm) != realm || strings.ContainsAny(realm, "/@\\\x00\r\n\t ") {
		return nil, fmt.Errorf("credential owner and valid optional Kerberos realm required")
	}
	return &Binder{credentials: credentials, realm: strings.ToUpper(realm)}, nil
}

func (binder *Binder) SPN(host string) (string, error) {
	if host == "" || strings.ContainsAny(host, "/@\\\x00\r\n\t ") {
		return "", fmt.Errorf("exact LDAP hostname required")
	}
	spn := "ldap/" + strings.TrimSuffix(host, ".")
	if binder.realm != "" {
		spn += "@" + binder.realm
	}
	return spn, nil
}

type security struct{ kerberos.SecurityContext }

func (*security) ConfirmBind() error { return nil }

func (binder *Binder) NewContext(ctx context.Context, host string, state *tls.ConnectionState) (adldap.SecurityContext, error) {
	spn, err := binder.SPN(host)
	if err != nil {
		return nil, err
	}
	lease, err := binder.credentials.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	identity, err := lease.Identity()
	if err != nil {
		return nil, err
	}
	if binder.realm != "" && binder.realm != identity.Realm {
		return nil, fmt.Errorf("LDAP and credential source realms differ")
	}
	if binder.realm == "" {
		spn += "@" + identity.Realm
	}
	value, err := lease.NewSecurityContextWithTLS(ctx, spn, state)
	if err != nil {
		return nil, err
	}
	return &security{value}, nil
}
