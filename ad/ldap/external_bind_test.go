package ldap_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	ldapwire "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/adtest"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

func generateClientCertForExternalBind(t *testing.T, cn string) (*x509.CertPool, *tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Client Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return pool, &tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
}

func TestLDAPExternalBindOverLDAPS(t *testing.T) {
	clientCAs, clientCert := generateClientCertForExternalBind(t, "alice@EXAMPLE.TEST")

	var sawExternal atomic.Bool
	var sawClientCN atomic.Value
	srv := adtest.New(t, adtest.Options{
		DNSNames:   []string{"dc01.example.test"},
		ClientCAs:  clientCAs,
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
	_, clientCert := generateClientCertForExternalBind(t, "alice@EXAMPLE.TEST")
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
