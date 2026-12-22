package adtls_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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

func syntheticRSAPubKey(modBits int) *rsa.PublicKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(modBits-1))
	n.Or(n, big.NewInt(1))
	return &rsa.PublicKey{N: n, E: 65537}
}

func TestPublicKeyStrengthNIST(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		pub      crypto.PublicKey
		wantDesc string
		wantBits int
	}{
		{"RSA-512", syntheticRSAPubKey(512), "RSA-512", 0},
		{"RSA-1024", syntheticRSAPubKey(1024), "RSA-1024", 80},
		{"RSA-1536", syntheticRSAPubKey(1536), "RSA-1536", 80},
		{"RSA-2048", syntheticRSAPubKey(2048), "RSA-2048", 112},
		{"RSA-3072", syntheticRSAPubKey(3072), "RSA-3072", 128},
		{"RSA-4096", syntheticRSAPubKey(4096), "RSA-4096", 128},
		{"RSA-7680", syntheticRSAPubKey(7680), "RSA-7680", 192},
		{"RSA-15360", syntheticRSAPubKey(15360), "RSA-15360", 256},
		{"ECDSA-P224", &p224.PublicKey, "ECDSA-P-224", 112},
		{"ECDSA-P256", &p256.PublicKey, "ECDSA-P-256", 128},
		{"ECDSA-P384", &p384.PublicKey, "ECDSA-P-384", 192},
		{"ECDSA-P521", &p521.PublicKey, "ECDSA-P-521", 256},
		{"Ed25519", edPub, "Ed25519", 128},
		{"Ed25519-nil", ed25519.PublicKey(nil), "Ed25519-invalid", 0},
		{"Ed25519-short", ed25519.PublicKey([]byte{1, 2, 3}), "Ed25519-invalid", 0},
		{"nil", nil, "<nil>", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			desc, bits := adtls.PublicKeyStrength(tc.pub)
			if desc != tc.wantDesc || bits != tc.wantBits {
				t.Fatalf("PublicKeyStrength(%s) = (%q, %d), want (%q, %d)", tc.name, desc, bits, tc.wantDesc, tc.wantBits)
			}
		})
	}
}

func TestSignatureCipherAndKeyExchangeStrength(t *testing.T) {
	sigCases := []struct {
		alg  x509.SignatureAlgorithm
		want int
	}{
		{x509.SHA256WithRSA, 128},
		{x509.SHA384WithRSAPSS, 192},
		{x509.ECDSAWithSHA512, 256},
		{x509.PureEd25519, 128},
		{x509.SHA1WithRSA, 0},
		{x509.MD5WithRSA, 0},
		{x509.UnknownSignatureAlgorithm, 0},
	}
	for _, tc := range sigCases {
		if got := adtls.SignatureStrength(tc.alg); got != tc.want {
			t.Fatalf("SignatureStrength(%v) = %d, want %d", tc.alg, got, tc.want)
		}
	}

	cipherCases := []struct {
		suite uint16
		want  int
	}{
		{tls.TLS_AES_256_GCM_SHA384, 256},
		{tls.TLS_CHACHA20_POLY1305_SHA256, 256},
		{tls.TLS_AES_128_GCM_SHA256, 128},
		{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, 112},
		{0xffff, 0},
	}
	for _, tc := range cipherCases {
		if got := adtls.CipherStrength(tc.suite); got != tc.want {
			t.Fatalf("CipherStrength(0x%04x) = %d, want %d", tc.suite, got, tc.want)
		}
	}

	kexCases := []struct {
		name     string
		state    tls.ConnectionState
		wantName string
		wantBits int
	}{
		{"P256", tls.ConnectionState{CurveID: tls.CurveP256}, "P-256", 128},
		{"X25519", tls.ConnectionState{CurveID: tls.X25519}, "X25519", 128},
		{"P384", tls.ConnectionState{CurveID: tls.CurveP384}, "P-384", 192},
		{"P521", tls.ConnectionState{CurveID: tls.CurveP521}, "P-521", 256},
		{"X25519MLKEM768", tls.ConnectionState{CurveID: tls.X25519MLKEM768}, "X25519MLKEM768", 128},
		{"SecP256r1MLKEM768", tls.ConnectionState{CurveID: tls.SecP256r1MLKEM768}, "SecP256r1MLKEM768", 128},
		{"SecP384r1MLKEM1024", tls.ConnectionState{CurveID: tls.SecP384r1MLKEM1024}, "SecP384r1MLKEM1024", 192},
		{
			"TLS12-RSA-2048",
			tls.ConnectionState{
				CipherSuite:      tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				PeerCertificates: []*x509.Certificate{{PublicKey: syntheticRSAPubKey(2048)}},
			},
			"RSA-2048",
			112,
		},
	}
	for _, tc := range kexCases {
		t.Run(tc.name, func(t *testing.T) {
			name, bits := adtls.KeyExchangeStrength(tc.state)
			if name != tc.wantName || bits != tc.wantBits {
				t.Fatalf("KeyExchangeStrength(%s) = (%q, %d), want (%q, %d)", tc.name, name, bits, tc.wantName, tc.wantBits)
			}
		})
	}
}

func TestAssessTLSStrengthChainsAndUnavailable(t *testing.T) {
	// P-384 root (192) + RSA-2048 leaf (112, SHA-384 sig = 192) + AES-256 + SecP384r1MLKEM1024 (192) => overall 112.
	p384RootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaLeafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "P384 Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &p384RootKey.PublicKey, p384RootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		Subject:            pkix.Name{CommonName: "dc01.example.test"},
		DNSNames:           []string{"dc01.example.test"},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &rsaLeafKey.PublicKey, p384RootKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	got := adtls.AssessTLSStrength(tls.ConnectionState{
		CipherSuite:      tls.TLS_AES_256_GCM_SHA384,
		CurveID:          tls.SecP384r1MLKEM1024,
		PeerCertificates: []*x509.Certificate{leafCert},
		VerifiedChains:   [][]*x509.Certificate{{leafCert, rootCert}},
	})
	if got.OverallBits != 112 || got.CipherBits != 256 || got.KeyExchangeBits != 192 ||
		got.CertificateKeyBits != 112 || got.CertificateSigBits != 192 || got.UnavailableReason != "" {
		t.Fatalf("unexpected AssessTLSStrength: %+v", got)
	}

	// PeerCertificates fallback (VerifiedChains empty) MUST still check intermediate signature.
	weakInterm := *rootCert
	weakInterm.RawIssuer = []byte("other-root")
	weakInterm.SignatureAlgorithm = x509.SHA1WithRSA
	weakChain := adtls.AssessTLSStrength(tls.ConnectionState{
		CipherSuite:      tls.TLS_AES_256_GCM_SHA384,
		CurveID:          tls.X25519,
		PeerCertificates: []*x509.Certificate{leafCert, &weakInterm},
	})
	if weakChain.OverallBits != 0 || weakChain.UnavailableReason == "" {
		t.Fatalf("expected weak intermediate signature without VerifiedChains to yield OverallBits=0, got %+v", weakChain)
	}

	// Unrelated trailing self-signed cert in PeerCertificates MUST NOT be treated as a chain anchor
	// to skip its own weak signature check.
	unrelated := testpki.NewCA(t, "Unrelated Weak Self-Signed")
	weakUnrelated := *unrelated.Cert
	weakUnrelated.SignatureAlgorithm = x509.SHA1WithRSA
	unrelatedChain := adtls.AssessTLSStrength(tls.ConnectionState{
		CipherSuite:      tls.TLS_AES_256_GCM_SHA384,
		CurveID:          tls.X25519,
		PeerCertificates: []*x509.Certificate{leafCert, &weakUnrelated},
	})
	if unrelatedChain.OverallBits != 0 || unrelatedChain.UnavailableReason == "" {
		t.Fatalf("expected unrelated trailing cert not to be treated as verified anchor, got %+v", unrelatedChain)
	}

	// Missing peer certificates & unknown cipher yields OverallBits == 0 with UnavailableReason.
	unavail := adtls.AssessTLSStrength(tls.ConnectionState{CipherSuite: 0xffff})
	if unavail.OverallBits != 0 || unavail.UnavailableReason == "" {
		t.Fatalf("expected OverallBits=0 with UnavailableReason, got %+v", unavail)
	}

	// Nil certificate entry in PeerCertificates must not panic and must yield OverallBits == 0.
	nilEntry := adtls.AssessTLSStrength(tls.ConnectionState{
		CipherSuite:      tls.TLS_AES_256_GCM_SHA384,
		CurveID:          tls.X25519,
		PeerCertificates: []*x509.Certificate{leafCert, nil},
	})
	if nilEntry.OverallBits != 0 || nilEntry.UnavailableReason == "" {
		t.Fatalf("expected nil PeerCertificates entry to yield OverallBits=0, got %+v", nilEntry)
	}
}

func TestOnVerifiedAbortAndPrePopulatedClientCertificateEvidence(t *testing.T) {
	pki := testpki.NewCA(t, "Callback CA")
	serverCert, _, _ := pki.IssueLeaf(t, "dc01.example.test", func(c *x509.Certificate) {
		c.DNSNames = []string{"dc01.example.test"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	clientCert, _, _ := pki.IssueLeaf(t, "alice", func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})

	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{pki.DER},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. ClientCertificate() is populated immediately at TLSConfig construction time
	// and stays populated even if server never requests a client certificate.
	cfg, ev, err := adtls.TLSConfig("dc01.example.test", trust, clientCert, adtls.ConfigOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ev.ClientCertificate() == nil || ev.ClientCertificate().ClassicalKeyStrength != 128 {
		t.Fatalf("expected pre-populated ClientCertificate evidence, got %+v", ev.ClientCertificate())
	}

	noClientAuthServer := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*serverCert},
	}
	if hsErr := runTestTLSHandshake(t, noClientAuthServer, cfg); hsErr != nil {
		t.Fatalf("handshake failed: %v", hsErr)
	}
	if ev.ClientCertificateRequested() || ev.ClientCertificatePresented() {
		t.Fatal("expected ClientCertificateRequested/Presented=false when server did not request client cert")
	}
	if ev.ClientCertificate() == nil || ev.ClientCertificate().Subject != clientCert.Leaf.Subject.String() {
		t.Fatalf("expected configured ClientCertificate metadata preserved after handshake, got %+v", ev.ClientCertificate())
	}

	// 2. OnVerified returning an error aborts the TLS handshake.
	wantAbort := errors.New("output sink failed")
	var callbackCalled bool
	abortCfg, _, err := adtls.TLSConfig("dc01.example.test", trust, nil, adtls.ConfigOptions{
		OnVerified: func(cs tls.ConnectionState, info adtls.ServerVerificationInfo) error {
			callbackCalled = true
			if !info.PolicyPassed || len(cs.PeerCertificates) == 0 {
				t.Fatalf("unexpected OnVerified arguments: info=%+v peers=%d", info, len(cs.PeerCertificates))
			}
			return wantAbort
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if hsErr := runTestTLSHandshake(t, noClientAuthServer, abortCfg); !errors.Is(hsErr, wantAbort) {
		t.Fatalf("expected handshake to abort with %v, got %v", wantAbort, hsErr)
	}
	if !callbackCalled {
		t.Fatal("expected OnVerified callback to be invoked")
	}
}
