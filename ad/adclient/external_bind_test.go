package adclient_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	ldapwire "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtest"
)

func generateADClientCert(t *testing.T, cn string) (*x509.CertPool, *tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AD Client CA"},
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

func TestADClientExternalBindOverLDAPS(t *testing.T) {
	clientCAs, clientCert := generateADClientCert(t, "svc-mail@EXAMPLE.TEST")

	var sawExternal atomic.Bool
	srv := adtest.New(t, adtest.Options{
		DNSNames:   []string{"dc01.example.test"},
		ClientCAs:  clientCAs,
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
	_, clientCert := generateADClientCert(t, "svc-mail@EXAMPLE.TEST")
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
