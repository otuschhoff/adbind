// Package gssapi adapts borrowed Kerberos credentials to LDAP authentication.
package gssapi

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/ldapclient"
)

type Binder struct {
	credentials *kerberos.Credentials
	realm       string
}

// New borrows the credential owner and never closes it.
func New(credentials *kerberos.Credentials, realm string) (*Binder, error) {
	if credentials == nil || realm == "" || strings.TrimSpace(realm) != realm || strings.ContainsAny(realm, "/@\\\x00\r\n\t ") {
		return nil, fmt.Errorf("credential owner and exact Kerberos realm required")
	}
	return &Binder{credentials: credentials, realm: strings.ToUpper(realm)}, nil
}

func (binder *Binder) SPN(host string) (string, error) {
	if host == "" || strings.ContainsAny(host, "/@\\\x00\r\n\t ") {
		return "", fmt.Errorf("exact LDAP hostname required")
	}
	return "ldap/" + strings.TrimSuffix(host, ".") + "@" + binder.realm, nil
}

type security struct{ kerberos.SecurityContext }

func (*security) ConfirmBind() error { return nil }

func (binder *Binder) NewContext(ctx context.Context, host string, _ *tls.ConnectionState) (ldapclient.SecurityContext, error) {
	spn, err := binder.SPN(host)
	if err != nil {
		return nil, err
	}
	lease, err := binder.credentials.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	value, err := lease.NewSecurityContext(ctx, spn)
	if err != nil {
		return nil, err
	}
	return &security{value}, nil
}
