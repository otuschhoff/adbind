package adclient_test

import (
	"context"
	"crypto/tls"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/internal/testpki"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

func TestADClientExternalBindOverLDAPS(t *testing.T) {
	ca := testpki.NewCA(t, "AD Client CA")
	clientCert, _, _ := ca.IssueLeaf(t, "svc-mail@EXAMPLE.TEST", nil)

	var sawExternal atomic.Bool
	srv := adtest.New(t, adtest.Options{
		DNSNames:   []string{"dc01.example.test"},
		ClientCAs:  ca.Pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
		BindHandler: func(_ context.Context, req adtest.BindRequest) adtest.BindReply {
			if req.Mechanism == "EXTERNAL" && len(req.PeerCertificates) > 0 && req.PeerCertificates[0].Subject.CommonName == "svc-mail@EXAMPLE.TEST" {
				sawExternal.Store(true)
				return adtest.BindReply{ResultCode: 0}
			}
			return adtest.BindReply{ResultCode: uint16(ldapwire.LDAPResultInvalidCredentials)}
		},
	})

	client, err := adclient.New(adclient.Options{
		Endpoint: &adclient.Endpoint{
			Hostname:  "dc01.example.test",
			Port:      636,
			Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		},
		Trust:             srv.Trust(),
		Protection:        "tls",
		ClientCertificate: clientCert,
		ExternalBind:      true,
		DialContext:       srv.DialContext,
	})
	if err != nil {
		t.Fatalf("adclient.New external bind: %v", err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	entries, err := client.Search(t.Context(), &ldapwire.SearchRequest{
		BaseDN:     "",
		Scope:      ldapwire.ScopeBaseObject,
		Filter:     "(objectClass=*)",
		Attributes: []string{"defaultNamingContext"},
	})
	if err != nil {
		t.Fatalf("RootDSE search over LDAPS EXTERNAL failed: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 RootDSE entry, got %d", len(entries))
	}
	if !sawExternal.Load() {
		t.Fatal("server did not observe SASL EXTERNAL bind from adclient")
	}
}

func TestADClientExternalBindValidation(t *testing.T) {
	ca := testpki.NewCA(t, "AD Client CA")
	clientCert, _, _ := ca.IssueLeaf(t, "svc-mail@EXAMPLE.TEST", nil)
	srv := adtest.New(t, adtest.Options{DNSNames: []string{"dc01.example.test"}})
	ep := &adclient.Endpoint{
		Hostname:  "dc01.example.test",
		Port:      636,
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}

	// Missing ClientCertificate rejected.
	if _, err := adclient.New(adclient.Options{
		Endpoint:     ep,
		Trust:        srv.Trust(),
		ExternalBind: true,
	}); err == nil {
		t.Fatal("expected ExternalBind without ClientCertificate to fail")
	}

	// ExternalBind combined with Authentication rejected.
	if _, err := adclient.New(adclient.Options{
		Endpoint:          ep,
		Trust:             srv.Trust(),
		ClientCertificate: clientCert,
		ExternalBind:      true,
		Authentication:    newBroker(t),
		Realm:             "EXAMPLE.TEST",
	}); err == nil {
		t.Fatal("expected ExternalBind combined with Authentication to fail")
	}
}
