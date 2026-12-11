// Package testpki provides ephemeral X.509 CA, leaf, and AD/PKINIT SAN
// certificate builders shared across SDK unit tests.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"sync/atomic"
	"testing"
	"time"
)

const (
	caValidityWindow   = 72 * time.Hour
	leafValidityBefore = time.Hour
	leafValidityAfter  = 12 * time.Hour
	krb5NameTypeSrv    = 2
	sanOtherNameTag    = 0
)

// CA is an ephemeral test certificate authority.
type CA struct {
	Cert   *x509.Certificate
	Key    *ecdsa.PrivateKey
	DER    []byte
	PEM    []byte
	Pool   *x509.CertPool
	serial atomic.Int64
}

// NewCA generates a self-signed ECDSA P-256 test CA.
func NewCA(t testing.TB, cn string) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test CA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-caValidityWindow),
		NotAfter:              now.Add(caValidityWindow),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ca := &CA{
		Cert: cert,
		Key:  key,
		DER:  der,
		PEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Pool: pool,
	}
	ca.serial.Store(1)
	return ca
}

// IssueLeaf issues an ECDSA P-256 leaf certificate signed by ca, returning the
// [*tls.Certificate] along with PEM-encoded certificate and PKCS#8 private key.
func (ca *CA) IssueLeaf(t testing.TB, cn string, mutate func(*x509.Certificate)) (*tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test leaf key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(ca.serial.Add(1)),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-leafValidityBefore),
		NotAfter:     now.Add(leafValidityAfter),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatalf("create test leaf cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal test leaf key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, certPEM, keyPEM
}

// UPNSANExtension builds an X.509 SubjectAltName extension carrying an Active
// Directory UserPrincipalName otherName (1.3.6.1.4.1.311.20.2.3).
func UPNSANExtension(t testing.TB, upn string) pkix.Extension {
	t.Helper()
	upnBytes, err := asn1.MarshalWithParams(upn, "utf8")
	if err != nil {
		t.Fatalf("marshal UPN SAN: %v", err)
	}
	return otherNameSANExtension(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}, upnBytes)
}

// PKINITSANExtension builds an X.509 SubjectAltName extension carrying an
// RFC 4556 id-pkinit-san KRB5PrincipalName otherName (1.3.6.1.5.2.2).
func PKINITSANExtension(t testing.TB, realm string, components ...string) pkix.Extension {
	t.Helper()
	type principalName struct {
		NameType   int32    `asn1:"explicit,tag:0"`
		NameString []string `asn1:"general,explicit,tag:1"`
	}
	type krb5Principal struct {
		Realm string        `asn1:"general,explicit,tag:0"`
		Name  principalName `asn1:"explicit,tag:1"`
	}
	kpBytes, err := asn1.Marshal(krb5Principal{
		Realm: realm,
		Name:  principalName{NameType: krb5NameTypeSrv, NameString: components},
	})
	if err != nil {
		t.Fatalf("marshal PKINIT SAN: %v", err)
	}
	return otherNameSANExtension(t, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2}, kpBytes)
}

func otherNameSANExtension(t testing.TB, oid asn1.ObjectIdentifier, valBytes []byte) pkix.Extension {
	t.Helper()
	type otherName struct {
		OID   asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"explicit,tag:0"`
	}
	onBytes, err := asn1.Marshal(otherName{
		OID:   oid,
		Value: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: valBytes},
	})
	if err != nil {
		t.Fatalf("marshal otherName: %v", err)
	}
	var seq asn1.RawValue
	if _, unmarshalErr := asn1.Unmarshal(onBytes, &seq); unmarshalErr != nil {
		t.Fatalf("unmarshal otherName: %v", unmarshalErr)
	}
	sanBytes, err := asn1.Marshal([]asn1.RawValue{{
		Class:      asn1.ClassContextSpecific,
		Tag:        sanOtherNameTag,
		IsCompound: true,
		Bytes:      seq.Bytes,
	}})
	if err != nil {
		t.Fatalf("marshal SAN extension: %v", err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanBytes}
}
