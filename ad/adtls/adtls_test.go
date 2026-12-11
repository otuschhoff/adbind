package adtls_test

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/internal/testpki"
)

func TestLoadAndCloneClientCertificate(t *testing.T) {
	pki := testpki.NewCA(t, "Test CA")
	orig, certPEM, keyPEM := pki.IssueLeaf(t, "dc01.example.test", func(c *x509.Certificate) {
		c.DNSNames = []string{"dc01.example.test"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	})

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

	// Mutate original slice and confirm both DER and Leaf.Raw are isolated.
	cloned, err := adtls.CloneClientCertificate(orig)
	if err != nil {
		t.Fatalf("CloneClientCertificate: %v", err)
	}
	origByte := orig.Certificate[0][0]
	orig.Certificate[0][0] ^= 0xff
	if cloned.Certificate[0][0] != origByte {
		t.Fatal("CloneClientCertificate did not deep-copy DER bytes")
	}
	if cloned.Leaf.Raw[0] != origByte {
		t.Fatal("CloneClientCertificate Leaf.Raw aliases caller DER slice")
	}

	// Typed-nil signer must be rejected with ErrClientCertificateInvalid.
	var nilRSA *rsa.PrivateKey
	if _, err := adtls.CloneClientCertificate(&tls.Certificate{
		Certificate: cloned.Certificate,
		PrivateKey:  nilRSA,
	}); !errors.Is(err, adtls.ErrClientCertificateInvalid) {
		t.Fatalf("expected ErrClientCertificateInvalid for typed-nil signer, got %v", err)
	}

	// Mismatched key must be rejected.
	other, _, _ := pki.IssueLeaf(t, "other.example.test", nil)
	if _, err := adtls.CloneClientCertificate(&tls.Certificate{
		Certificate: cloned.Certificate,
		PrivateKey:  other.PrivateKey,
	}); !errors.Is(err, adtls.ErrClientCertificateInvalid) {
		t.Fatalf("expected ErrClientCertificateInvalid for mismatched signer, got %v", err)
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
	pki := testpki.NewCA(t, "Client CA")
	now := time.Now().UTC()

	tlsCert, _, _ := pki.IssueLeaf(t, "alice", func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
	if err := adtls.ValidateClientCertificate(tlsCert, adtls.ClientCertTLS, now); err != nil {
		t.Fatalf("expected valid TLS client cert: %v", err)
	}
	if err := adtls.ValidateClientCertificate(tlsCert, adtls.ClientCertPKINIT, now); !errors.Is(err, adtls.ErrClientCertificateInvalid) {
		t.Fatalf("expected TLS-only cert to fail PKINIT validation with ErrClientCertificateInvalid, got %v", err)
	}

	// PKINIT EKU without ClientAuth (and without Smartcard Logon) must fail early.
	pkinitNoClientAuth, _, _ := pki.IssueLeaf(t, "alice", func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 2, 3, 4}}
	})
	if err := adtls.ValidateClientCertificate(pkinitNoClientAuth, adtls.ClientCertPKINIT, now); !errors.Is(err, adtls.ErrClientCertificateInvalid) {
		t.Fatalf("expected PKINIT EKU without ClientAuth to fail validation, got %v", err)
	}

	pkinitCert, _, _ := pki.IssueLeaf(t, "alice", func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 2, 3, 4}}
		c.ExtraExtensions = []pkix.Extension{testpki.UPNSANExtension(t, "alice@EXAMPLE.TEST")}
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
	if err := adtls.ValidateClientCertificate(tlsCert, adtls.ClientCertTLS, now.Add(48*time.Hour)); !errors.Is(err, adtls.ErrClientCertificateInvalid) {
		t.Fatalf("expected expired client cert to be rejected, got %v", err)
	}

	// Missing KeyUsageDigitalSignature rejected.
	noSig, _, _ := pki.IssueLeaf(t, "alice", func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageKeyEncipherment
	})
	if err := adtls.ValidateClientCertificate(noSig, adtls.ClientCertTLS, now); !errors.Is(err, adtls.ErrClientCertificateInvalid) {
		t.Fatalf("expected cert without KeyUsageDigitalSignature to be rejected, got %v", err)
	}
}

func TestCABundleStrictParsing(t *testing.T) {
	pki := testpki.NewCA(t, "Root CA")
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(path, pki.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	certs, err := adtls.LoadCABundle(path)
	if err != nil || len(certs) != 1 {
		t.Fatalf("LoadCABundle failed: certs=%d err=%v", len(certs), err)
	}

	// Reject trailing garbage.
	if _, err := adtls.ParseCABundlePEM(append(append([]byte{}, pki.PEM...), []byte("not-pem")...)); err == nil {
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
	pki := testpki.NewCA(t, "Server CA")
	otherPKI := testpki.NewCA(t, "Other CA")
	serverCert, _, _ := pki.IssueLeaf(t, "dc01.example.test", func(c *x509.Certificate) {
		c.DNSNames = []string{"dc01.example.test"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	clientCert, _, _ := pki.IssueLeaf(t, "alice", func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})

	certSum := sha256.Sum256(pki.DER)
	spkiSum := sha256.Sum256(pki.Cert.RawSubjectPublicKeyInfo)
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

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*serverCert},
		ClientCAs:    pki.Pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	// 1. Trusted mTLS with Allow SPKI selector records full evidence.
	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{pki.DER},
		Allow:        []adtls.CASelector{allowSPKISel},
	})
	if err != nil {
		t.Fatalf("PrepareTrust: %v", err)
	}
	if !trust.HasCustomPolicy() {
		t.Fatal("expected HasCustomPolicy=true when Allow selector is set")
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

	// 2. Deny selector rejects otherwise trusted CA with ErrCAPolicyRejected.
	deniedTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{pki.DER},
		Deny:         []adtls.CASelector{allowCertSel},
	})
	if err != nil {
		t.Fatalf("PrepareTrust deny: %v", err)
	}
	denyCfg, _, err := adtls.TLSConfig("dc01.example.test", deniedTrust, clientCert, adtls.ConfigOptions{})
	if err != nil {
		t.Fatalf("TLSConfig deny: %v", err)
	}
	if hsErr := runHandshake(t, serverTLS, denyCfg); !errors.Is(hsErr, adtls.ErrCAPolicyRejected) {
		t.Fatalf("expected ErrCAPolicyRejected for denied CA selector, got %v", hsErr)
	}

	// 3. ExpiredServerCertificateGrace accepts expired leaf within grace and emits warning.
	expiredLeaf, _, _ := pki.IssueLeaf(t, "dc01.example.test", func(c *x509.Certificate) {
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
		Certificates:                  [][]byte{pki.DER},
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
		Certificates:                    [][]byte{otherPKI.DER},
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
	serverWithChain := *serverCert
	serverWithChain.Certificate = [][]byte{serverCert.Certificate[0], pki.DER}
	plainServerTLS := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverWithChain}}
	if err := runHandshake(t, plainServerTLS, unvCfg); err != nil {
		t.Fatalf("expected unverifiable issuer exception with supplied chain to succeed: %v", err)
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

	// Platform check for ErrFeatureUnavailable on Windows/Darwin/iOS.
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		_, err := adtls.PrepareTrust(adtls.ServerTrust{
			Mode:                          adtls.RootsSystem,
			ExpiredServerCertificateGrace: time.Hour,
		})
		if !errors.Is(err, adtls.ErrFeatureUnavailable) {
			t.Fatalf("expected ErrFeatureUnavailable on %s, got %v", runtime.GOOS, err)
		}
	}
}
