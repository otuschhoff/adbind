package ldap_test

import (
	"context"
	"crypto/tls"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/internal/testpki"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

func TestLDAPExternalBindOverLDAPS(t *testing.T) {
	ca := testpki.NewCA(t, "Client Test CA")
	clientCert, _, _ := ca.IssueLeaf(t, "alice@EXAMPLE.TEST", nil)

	var sawExternal atomic.Bool
	var sawClientCN atomic.Value
	srv := adtest.New(t, adtest.Options{
		DNSNames:   []string{"dc01.example.test"},
		ClientCAs:  ca.Pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
		BindHandler: func(_ context.Context, req adtest.BindRequest) adtest.BindReply {
			if req.Mechanism == "EXTERNAL" && len(req.Credentials) == 0 && len(req.PeerCertificates) > 0 {
				sawExternal.Store(true)
				sawClientCN.Store(req.PeerCertificates[0].Subject.CommonName)
				return adtest.BindReply{ResultCode: 0}
			}
			return adtest.BindReply{ResultCode: uint16(ldapwire.LDAPResultInvalidCredentials)}
		},
	})

	client, err := adldap.New(adldap.Options{
		Endpoint:          "ldaps://dc01.example.test:636",
		Trust:             srv.Trust(),
		Protection:        "tls",
		ClientCertificate: clientCert,
		ExternalBind:      true,
		Dialer:            srv,
	})
	if err != nil {
		t.Fatalf("ldap.New external bind: %v", err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	entries, err := client.Search(t.Context(), &ldapwire.SearchRequest{
		BaseDN:     "",
		Scope:      ldapwire.ScopeBaseObject,
		Filter:     "(objectClass=*)",
		Attributes: []string{"defaultNamingContext"},
	})
	if err != nil {
		t.Fatalf("Search over EXTERNAL-bound LDAPS failed: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 RootDSE entry, got %d", len(entries))
	}
	if !sawExternal.Load() {
		t.Fatal("server did not observe SASL EXTERNAL bind")
	}
	if got, _ := sawClientCN.Load().(string); got != "alice@EXAMPLE.TEST" {
		t.Fatalf("server observed unexpected client cert CN %q", got)
	}
}

func TestLDAPExternalBindValidation(t *testing.T) {
	ca := testpki.NewCA(t, "Client Test CA")
	clientCert, _, _ := ca.IssueLeaf(t, "alice@EXAMPLE.TEST", nil)
	srv := adtest.New(t, adtest.Options{DNSNames: []string{"dc01.example.test"}})

	cases := []struct {
		name string
		opts adldap.Options
	}{
		{
			name: "rejects ldap:// scheme",
			opts: adldap.Options{
				Endpoint:          "ldap://dc01.example.test:389",
				Trust:             srv.Trust(),
				Protection:        "tls",
				ClientCertificate: clientCert,
				ExternalBind:      true,
			},
		},
		{
			name: "rejects missing client cert",
			opts: adldap.Options{
				Endpoint:     "ldaps://dc01.example.test:636",
				Trust:        srv.Trust(),
				Protection:   "tls",
				ExternalBind: true,
			},
		},
		{
			name: "rejects combined Binder and ExternalBind",
			opts: adldap.Options{
				Endpoint:          "ldaps://dc01.example.test:636",
				Trust:             srv.Trust(),
				Protection:        "tls",
				ClientCertificate: clientCert,
				ExternalBind:      true,
				Binder:            &adtest.Binder{},
			},
		},
		{
			name: "rejects gss_seal with client cert",
			opts: adldap.Options{
				Endpoint:          "ldap://dc01.example.test:389",
				Protection:        "gss_seal",
				ClientCertificate: clientCert,
				Binder:            &adtest.Binder{},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := adldap.New(tc.opts); err == nil {
				t.Fatalf("expected ldap.New(%s) to fail", tc.name)
			}
		})
	}
}
