package adtls_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/internal/testpki"
)

func TestPreparedTrustVerifyClientAndServerTLSConfig(t *testing.T) {
	t.Parallel()

	ca := testpki.NewCA(t, "Server mTLS CA")
	clientLeaf, _, _ := ca.IssueLeaf(t, "alice", func(tmpl *x509.Certificate) {
		tmpl.EmailAddresses = []string{"alice@example.test"}
	})
	serverLeaf, _, _ := ca.IssueLeaf(t, "mail.example.test", func(tmpl *x509.Certificate) {
		tmpl.DNSNames = []string{"mail.example.test"}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	now := time.Now().UTC()

	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{ca.Cert.Raw},
		Allow:        []adtls.CASelector{{Kind: adtls.CACertificateSHA256, Digest: sha256.Sum256(ca.Cert.Raw)}},
	})
	if err != nil {
		t.Fatalf("PrepareTrust: %v", err)
	}

	info, err := trust.VerifyClient([]*x509.Certificate{clientLeaf.Leaf}, now, adtls.ClientVerifyOptions{})
	if err != nil || !info.PolicyPassed || !info.AllowConfigured || info.AnchorSHA256 == "" {
		t.Fatalf("VerifyClient(valid) = (%+v, %v)", info, err)
	}

	// CA cert presented as leaf is rejected.
	if _, caLeafErr := trust.VerifyClient([]*x509.Certificate{ca.Cert}, now, adtls.ClientVerifyOptions{}); !errors.Is(caLeafErr, adtls.ErrClientCertificateInvalid) {
		t.Fatalf("expected ErrClientCertificateInvalid for CA leaf, got %v", caLeafErr)
	}

	// Denied CA selector rejects verified chain.
	denyTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{ca.Cert.Raw},
		Deny:         []adtls.CASelector{{Kind: adtls.CACertificateSHA256, Digest: sha256.Sum256(ca.Cert.Raw)}},
	})
	if err != nil {
		t.Fatalf("PrepareTrust(deny): %v", err)
	}
	if _, denyErr := denyTrust.VerifyClient([]*x509.Certificate{clientLeaf.Leaf}, now, adtls.ClientVerifyOptions{}); !errors.Is(denyErr, adtls.ErrCAPolicyRejected) {
		t.Fatalf("expected ErrCAPolicyRejected, got %v", denyErr)
	}

	// ServerTLSConfig enforces TLS 1.2+ floor, ClientAuth mode, and CA policy via VerifyConnection.
	cfg, err := adtls.ServerTLSConfig(serverLeaf, trust, adtls.ServerConfigOptions{RequireClientCert: true})
	if err != nil || cfg.MinVersion != tls.VersionTLS12 || cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil || cfg.VerifyConnection == nil {
		t.Fatalf("ServerTLSConfig(require) = (%+v, %v)", cfg, err)
	}
	if vcErr := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientLeaf.Leaf}}); vcErr != nil {
		t.Fatalf("VerifyConnection(allowed) = %v", vcErr)
	}
	denyCfg, err := adtls.ServerTLSConfig(serverLeaf, denyTrust, adtls.ServerConfigOptions{RequireClientCert: true})
	if err != nil || denyCfg.VerifyConnection == nil {
		t.Fatalf("ServerTLSConfig(deny) = (%+v, %v)", denyCfg, err)
	}
	if vcErr := denyCfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientLeaf.Leaf}}); !errors.Is(vcErr, adtls.ErrCAPolicyRejected) {
		t.Fatalf("VerifyConnection(denied) = %v, want ErrCAPolicyRejected", vcErr)
	}
	optCfg, err := adtls.ServerTLSConfig(serverLeaf, trust, adtls.ServerConfigOptions{})
	if err != nil || optCfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("ServerTLSConfig(if-given) = (%+v, %v)", optCfg, err)
	}
	if vcErr := optCfg.VerifyConnection(tls.ConnectionState{}); vcErr != nil {
		t.Fatalf("VerifyConnection(no client cert) = %v", vcErr)
	}
	if _, noKeyErr := adtls.ServerTLSConfig(&tls.Certificate{Certificate: serverLeaf.Certificate}, trust, adtls.ServerConfigOptions{}); noKeyErr == nil {
		t.Fatal("expected missing PrivateKey to be rejected")
	}
	var typedNilKey *ecdsa.PrivateKey
	if _, typedNilErr := adtls.ServerTLSConfig(&tls.Certificate{Certificate: serverLeaf.Certificate, PrivateKey: typedNilKey}, trust, adtls.ServerConfigOptions{}); typedNilErr == nil {
		t.Fatal("expected typed-nil PrivateKey to be rejected")
	}
	if _, lowErr := adtls.ServerTLSConfig(serverLeaf, trust, adtls.ServerConfigOptions{MinVersion: tls.VersionTLS10}); lowErr == nil {
		t.Fatal("expected TLS 1.0 MinVersion to be rejected")
	}
}

func TestExtractClientPrincipalAndChainCertificates(t *testing.T) {
	t.Parallel()

	ca := testpki.NewCA(t, "Principal CA")
	leaf, _, _ := ca.IssueLeaf(t, "bob-cn", nil)
	gotCN, err := adtls.ExtractClientPrincipal(leaf.Leaf)
	if err != nil || gotCN != "bob-cn" {
		t.Fatalf("ExtractClientPrincipal(CN) = (%q, %v)", gotCN, err)
	}

	upnLeaf, _, _ := ca.IssueLeaf(t, "upn-cn", func(tmpl *x509.Certificate) {
		tmpl.EmailAddresses = []string{"fallback@example.test"}
		tmpl.ExtraExtensions = []pkix.Extension{testpki.UPNSANExtension(t, "alice@EXAMPLE.TEST")}
	})
	gotUPN, err := adtls.ExtractClientPrincipal(upnLeaf.Leaf)
	if err != nil || gotUPN != "alice@EXAMPLE.TEST" {
		t.Fatalf("ExtractClientPrincipal(UPN) = (%q, %v)", gotUPN, err)
	}

	emailCert := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		Subject:        pkix.Name{CommonName: "fallback-cn"},
		EmailAddresses: []string{"carol@example.test"},
	}
	gotEmail, err := adtls.ExtractClientPrincipal(emailCert)
	if err != nil || gotEmail != "carol@example.test" {
		t.Fatalf("ExtractClientPrincipal(email) = (%q, %v)", gotEmail, err)
	}

	if _, emptyErr := adtls.ExtractClientPrincipal(&x509.Certificate{}); emptyErr == nil {
		t.Fatal("expected error for certificate with no identifiers")
	}

	state := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
		PeerCertificates: []*x509.Certificate{leaf.Leaf, ca.Cert},
		VerifiedChains:   [][]*x509.Certificate{{leaf.Leaf, ca.Cert}},
	}
	certs := adtls.ChainCertificates(state)
	if len(certs) != 2 || certs[0] != leaf.Leaf || certs[1] != ca.Cert {
		t.Fatalf("ChainCertificates returned %d certs, want 2 deduplicated", len(certs))
	}
	assessment := adtls.AssessTLSStrength(state)
	if assessment.VerifiedChainBits == 0 {
		t.Fatalf("expected non-zero VerifiedChainBits, got %+v", assessment)
	}
}
