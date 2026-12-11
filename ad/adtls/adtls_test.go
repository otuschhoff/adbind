package adtls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
)

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caDER  []byte
	caPEM  []byte
}

func newTestPKI(t *testing.T, cn string) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-72 * time.Hour),
		NotAfter:              now.Add(72 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return &testPKI{
		caCert: cert,
		caKey:  key,
		caDER:  der,
		caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (p *testPKI) issueLeaf(t *testing.T, mutate func(*x509.Certificate)) (*tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "dc01.example.test"},
		DNSNames:     []string{"dc01.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, certPEM, keyPEM
}

func encodeUPNSAN(t *testing.T, upn string) pkix.Extension {
	t.Helper()
	upnBytes, err := asn1.MarshalWithParams(upn, "utf8")
	if err != nil {
		t.Fatalf("marshal UPN: %v", err)
	}
	type otherName struct {
		OID   asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"explicit,tag:0"`
	}
	onBytes, err := asn1.Marshal(otherName{
		OID:   asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3},
		Value: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: upnBytes},
	})
	if err != nil {
		t.Fatalf("marshal otherName: %v", err)
	}
	// Replace outer SEQUENCE tag with implicit [0] constructed GeneralName.
	var seq asn1.RawValue
	if _, unmarshalErr := asn1.Unmarshal(onBytes, &seq); unmarshalErr != nil {
		t.Fatalf("unmarshal otherName: %v", unmarshalErr)
	}
	sanBytes, err := asn1.Marshal([]asn1.RawValue{{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      seq.Bytes,
	}})
	if err != nil {
		t.Fatalf("marshal SAN: %v", err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanBytes}
}

func TestLoadAndCloneClientCertificate(t *testing.T) {
	pki := newTestPKI(t, "Test CA")
	orig, certPEM, keyPEM := pki.issueLeaf(t, nil)

	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.pem")
	keyFile := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := adtls.LoadClientCertificate(certFile, keyFile)
	if err != nil {
		t.Fatalf("LoadClientCertificate: %v", err)
	}
	if loaded.Leaf == nil || loaded.Leaf.Subject.CommonName != "dc01.example.test" {
		t.Fatalf("unexpected loaded leaf: %+v", loaded.Leaf)
	}

	// Mutate original slice and confirm clone is isolated.
	cloned, err := adtls.CloneClientCertificate(orig)
	if err != nil {
		t.Fatalf("CloneClientCertificate: %v", err)
	}
	orig.Certificate[0][0] ^= 0xff
	if cloned.Certificate[0][0] == orig.Certificate[0][0] {
		t.Fatal("CloneClientCertificate did not deep-copy DER bytes")
	}

	// Typed-nil signer must be rejected.
	var nilRSA *rsa.PrivateKey
	if _, err := adtls.CloneClientCertificate(&tls.Certificate{
		Certificate: cloned.Certificate,
		PrivateKey:  nilRSA,
	}); err == nil {
		t.Fatal("expected typed-nil signer to be rejected")
	}

	// Mismatched key must be rejected.
	other, _, _ := pki.issueLeaf(t, nil)
	if _, err := adtls.CloneClientCertificate(&tls.Certificate{
		Certificate: cloned.Certificate,
		PrivateKey:  other.PrivateKey,
	}); err == nil {
		t.Fatal("expected mismatched signer to be rejected")
	}

	// World-readable key rejected on Unix.
	if runtime.GOOS != "windows" {
		badKey := filepath.Join(dir, "world.key")
		if err := os.WriteFile(badKey, keyPEM, 0o644); err != nil { //nolint:gosec // Intentional world-readable key fixture to verify rejection.
			t.Fatal(err)
		}
		if _, err := adtls.LoadClientCertificate(certFile, badKey); err == nil {
			t.Fatal("expected world-readable private key to be rejected")
		}
	}
}

func TestValidateClientCertificateAndSANExtraction(t *testing.T) {
	pki := newTestPKI(t, "Client CA")
	now := time.Now().UTC()

	tlsCert, _, _ := pki.issueLeaf(t, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
	if err := adtls.ValidateClientCertificate(tlsCert, adtls.ClientCertTLS, now); err != nil {
		t.Fatalf("expected valid TLS client cert: %v", err)
	}
	if err := adtls.ValidateClientCertificate(tlsCert, adtls.ClientCertPKINIT, now); err == nil {
		t.Fatal("expected TLS-only cert to fail PKINIT validation")
	}

	pkinitCert, _, _ := pki.issueLeaf(t, func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 2, 3, 4}}
		c.ExtraExtensions = []pkix.Extension{encodeUPNSAN(t, "alice@EXAMPLE.TEST")}
	})
	if err := adtls.ValidateClientCertificate(pkinitCert, adtls.ClientCertPKINIT, now); err != nil {
		t.Fatalf("expected valid PKINIT cert: %v", err)
	}
	principals, err := adtls.ExtractCertificatePrincipals(pkinitCert.Leaf)
	if err != nil {
		t.Fatalf("ExtractCertificatePrincipals: %v", err)
	}
	if len(principals) != 1 || principals[0] != "alice@EXAMPLE.TEST" {
		t.Fatalf("unexpected extracted principals: %v", principals)
	}

	// Expired cert rejected.
	if err := adtls.ValidateClientCertificate(tlsCert, adtls.ClientCertTLS, now.Add(48*time.Hour)); err == nil {
		t.Fatal("expected expired client cert to be rejected")
	}

	// Missing KeyUsageDigitalSignature rejected.
	noSig, _, _ := pki.issueLeaf(t, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageKeyEncipherment
	})
	if err := adtls.ValidateClientCertificate(noSig, adtls.ClientCertTLS, now); err == nil {
		t.Fatal("expected cert without KeyUsageDigitalSignature to be rejected")
	}
}

func TestCABundleStrictParsing(t *testing.T) {
	pki := newTestPKI(t, "Root CA")
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(path, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	certs, err := adtls.LoadCABundle(path)
	if err != nil || len(certs) != 1 {
		t.Fatalf("LoadCABundle failed: certs=%d err=%v", len(certs), err)
	}

	// Reject trailing garbage.
	if _, err := adtls.ParseCABundlePEM(append(append([]byte{}, pki.caPEM...), []byte("not-pem")...)); err == nil {
		t.Fatal("expected trailing garbage to be rejected")
	}
	// Reject non-CERTIFICATE block.
	badBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	if _, err := adtls.ParseCABundlePEM(badBlock); err == nil {
		t.Fatal("expected non-CERTIFICATE PEM block to be rejected")
	}
	// Reject empty bundle.
	if _, err := adtls.ParseCABundlePEM([]byte("   \n\t ")); err == nil {
		t.Fatal("expected empty bundle to be rejected")
	}
}

func TestCASelectorAndHandshakePolicies(t *testing.T) {
	pki := newTestPKI(t, "Server CA")
	otherPKI := newTestPKI(t, "Other CA")
	serverCert, _, _ := pki.issueLeaf(t, func(c *x509.Certificate) {
		c.DNSNames = []string{"dc01.example.test"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	clientCert, _, _ := pki.issueLeaf(t, func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: "alice"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})

	certSum := sha256.Sum256(pki.caDER)
	spkiSum := sha256.Sum256(pki.caCert.RawSubjectPublicKeyInfo)
	allowCertSel, err := adtls.ParseCASelector("cert-sha256:" + strings.ToUpper(hex.EncodeToString(certSum[:])))
	if err != nil {
		t.Fatalf("ParseCASelector cert: %v", err)
	}
	allowSPKISel, err := adtls.ParseCASelector("spki-sha256:" + hex.EncodeToString(spkiSum[:]))
	if err != nil {
		t.Fatalf("ParseCASelector spki: %v", err)
	}
	if _, parseErr := adtls.ParseCASelector("md5:deadbeef"); parseErr == nil {
		t.Fatal("expected invalid selector kind to fail")
	}

	runHandshake := func(t *testing.T, serverTLS *tls.Config, clientTLS *tls.Config) error {
		t.Helper()
		ln, listenErr := net.Listen("tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen: %v", listenErr)
		}
		defer func() { _ = ln.Close() }()
		srvErr := make(chan error, 1)
		go func() {
			raw, accErr := ln.Accept()
			if accErr != nil {
				srvErr <- accErr
				return
			}
			defer func() { _ = raw.Close() }()
			s := tls.Server(raw, serverTLS.Clone())
			srvErr <- s.Handshake()
		}()
		rawCli, dialErr := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if dialErr != nil {
			t.Fatalf("dial: %v", dialErr)
		}
		defer func() { _ = rawCli.Close() }()
		cli := tls.Client(rawCli, clientTLS.Clone())
		hsErr := cli.Handshake()
		_ = rawCli.Close()
		if srvHandshakeErr := <-srvErr; srvHandshakeErr != nil && hsErr == nil {
			hsErr = srvHandshakeErr
		}
		return hsErr
	}

	caPool := x509.NewCertPool()
	caPool.AddCert(pki.caCert)
	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*serverCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	// 1. Trusted mTLS with Allow SPKI selector records full evidence.
	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{pki.caDER},
		Allow:        []adtls.CASelector{allowSPKISel},
	})
	if err != nil {
		t.Fatalf("PrepareTrust: %v", err)
	}
	cfg, ev, err := adtls.TLSConfig("dc01.example.test", trust, clientCert, adtls.ConfigOptions{})
	if err != nil {
		t.Fatalf("TLSConfig: %v", err)
	}
	if hsErr := runHandshake(t, serverTLS, cfg); hsErr != nil {
		t.Fatalf("trusted mTLS handshake failed: %v", hsErr)
	}
	sv := ev.ServerVerification()
	if !sv.Trusted || !sv.PolicyPassed || sv.AnchorSHA256 != hex.EncodeToString(certSum[:]) {
		t.Fatalf("unexpected ServerVerification: %+v", sv)
	}
	if !ev.ClientCertificateRequested() || !ev.ClientCertificatePresented() || ev.ClientCertificate() == nil {
		t.Fatalf("expected client certificate evidence to be populated")
	}
	if ev.ClientCertificate().ClassicalKeyStrength != 256 {
		t.Fatalf("unexpected client key strength: %d", ev.ClientCertificate().ClassicalKeyStrength)
	}

	// 2. Deny selector rejects otherwise trusted CA.
	deniedTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{pki.caDER},
		Deny:         []adtls.CASelector{allowCertSel},
	})
	if err != nil {
		t.Fatalf("PrepareTrust deny: %v", err)
	}
	denyCfg, _, err := adtls.TLSConfig("dc01.example.test", deniedTrust, clientCert, adtls.ConfigOptions{})
	if err != nil {
		t.Fatalf("TLSConfig deny: %v", err)
	}
	if hsErr := runHandshake(t, serverTLS, denyCfg); hsErr == nil {
		t.Fatal("expected denied CA selector to fail handshake")
	}

	// 3. ExpiredServerCertificateGrace accepts expired leaf within grace and emits warning.
	expiredLeaf, _, _ := pki.issueLeaf(t, func(c *x509.Certificate) {
		c.DNSNames = []string{"dc01.example.test"}
		c.NotBefore = time.Now().UTC().Add(-48 * time.Hour)
		c.NotAfter = time.Now().UTC().Add(-2 * time.Hour)
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	expiredServerTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*expiredLeaf},
	}
	graceTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:                          adtls.RootsReplace,
		Certificates:                  [][]byte{pki.caDER},
		ExpiredServerCertificateGrace: 6 * time.Hour,
	})
	if err != nil {
		t.Fatalf("PrepareTrust grace: %v", err)
	}
	var warned string
	graceCfg, graceEv, err := adtls.TLSConfig("dc01.example.test", graceTrust, nil, adtls.ConfigOptions{
		Warn: func(msg string) { warned = msg },
	})
	if err != nil {
		t.Fatalf("TLSConfig grace: %v", err)
	}
	if hsErr := runHandshake(t, expiredServerTLS, graceCfg); hsErr != nil {
		t.Fatalf("expected expired cert within grace to succeed: %v", hsErr)
	}
	if !graceEv.ServerVerification().ExpiryExceptionUsed || graceEv.ServerVerification().ExpiredLeafAge <= 0 || warned == "" {
		t.Fatalf("expected expiry exception evidence and warning, got %+v warned=%q", graceEv.ServerVerification(), warned)
	}

	// 4. InsecureAllowUnverifiableIssuer accepts unknown CA with valid hostname, warns.
	unverifiedTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:                            adtls.RootsReplace,
		Certificates:                    [][]byte{otherPKI.caDER},
		InsecureAllowUnverifiableIssuer: true,
	})
	if err != nil {
		t.Fatalf("PrepareTrust unverifiable: %v", err)
	}
	warned = ""
	unvCfg, unvEv, err := adtls.TLSConfig("dc01.example.test", unverifiedTrust, nil, adtls.ConfigOptions{
		Warn: func(msg string) { warned = msg },
	})
	if err != nil {
		t.Fatalf("TLSConfig unverifiable: %v", err)
	}
	plainServerTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*serverCert}}
	if err := runHandshake(t, plainServerTLS, unvCfg); err != nil {
		t.Fatalf("expected unverifiable issuer exception to succeed: %v", err)
	}
	if !unvEv.ServerVerification().IssuerExceptionUsed || warned == "" {
		t.Fatalf("expected issuer exception evidence and warning, got %+v warned=%q", unvEv.ServerVerification(), warned)
	}

	// Non-CA cert rejected by PrepareTrust.
	if _, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{serverCert.Certificate[0]},
	}); err == nil {
		t.Fatal("expected non-CA certificate to be rejected by PrepareTrust")
	}

	// Platform check for ErrFeatureUnavailable on Windows/Darwin.
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		_, err := adtls.PrepareTrust(adtls.ServerTrust{
			Mode:                          adtls.RootsSystem,
			ExpiredServerCertificateGrace: time.Hour,
		})
		if !errors.Is(err, adtls.ErrFeatureUnavailable) {
			t.Fatalf("expected ErrFeatureUnavailable on %s, got %v", runtime.GOOS, err)
		}
	}
}
