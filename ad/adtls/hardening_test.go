package adtls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/internal/testpki"
)

func nextTestSerial(t *testing.T) *big.Int {
	t.Helper()
	limit := new(big.Int).Lsh(big.NewInt(1), 120)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		t.Fatalf("generate test serial: %v", err)
	}
	return serial.Add(serial, big.NewInt(1))
}

func makeCAWithOptions(
	t *testing.T,
	cn string,
	parent *x509.Certificate,
	parentKey *ecdsa.PrivateKey,
	mutate func(*x509.Certificate),
) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          nextTestSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-72 * time.Hour),
		NotAfter:              now.Add(72 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if mutate != nil {
		mutate(tmpl)
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("create CA cert %q: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert %q: %v", cn, err)
	}
	return cert, key, der
}

const testServerDNSName = "dc01.example.test"

func issueServerLeaf(
	t *testing.T,
	issuer *x509.Certificate,
	issuerKey *ecdsa.PrivateKey,
	mutate func(*x509.Certificate),
) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: nextTestSerial(t),
		Subject:      pkix.Name{CommonName: testServerDNSName},
		DNSNames:     []string{testServerDNSName},
		NotBefore:    now.Add(-2 * time.Hour),
		NotAfter:     now.Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	signerCert := tmpl
	signerKey := key
	if issuer != nil {
		signerCert = issuer
		signerKey = issuerKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("create server leaf: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse server leaf: %v", err)
	}
	return cert
}

func selectorForCert(t *testing.T, cert *x509.Certificate) adtls.CASelector {
	t.Helper()
	sum := sha256.Sum256(cert.Raw)
	sel, err := adtls.ParseCASelector("cert-sha256:" + hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatalf("ParseCASelector: %v", err)
	}
	return sel
}

func TestParseCABundlePEMStrictFraming(t *testing.T) {
	ca1 := testpki.NewCA(t, "CA One")
	ca2 := testpki.NewCA(t, "CA Two")

	// Valid two-cert bundle with surrounding whitespace succeeds.
	validTwo := append(append([]byte("\n  "), ca1.PEM...), append([]byte("\r\n\t\n"), ca2.PEM...)...)
	certs, err := adtls.ParseCABundlePEM(validTwo)
	if err != nil || len(certs) != 2 {
		t.Fatalf("expected 2 valid certs, got %d err=%v", len(certs), err)
	}

	headerBlock := pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   ca1.DER,
	})
	badPayloads := []struct {
		name string
		body []byte
	}{
		{"junk", []byte("random junk line\n")},
		{"truncated-begin", []byte("-----BEGIN CERTIFICATE----\nAAAA\n-----END CERTIFICATE-----\n")},
		{"begin-trailing-junk", []byte("-----BEGIN CERTIFICATE-----junk\nAAAA\n-----END CERTIFICATE-----\n")},
		{"wrong-end", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n")},
		{"extra-end", []byte("-----END CERTIFICATE-----\n")},
		{"end-trailing-junk", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----junk\n")},
		{"embedded-cr-header", []byte("-----BEGIN CERTIFICATE-----\r \nAAAA\n-----END CERTIFICATE-----\n")},
		{"pem-header", headerBlock},
		{"non-cert-block", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}})},
	}

	for _, bad := range badPayloads {
		positions := []struct {
			pos  string
			data []byte
		}{
			{"alone", bad.body},
			{"before", append(slices.Clone(bad.body), ca1.PEM...)},
			{"between", append(append(slices.Clone(ca1.PEM), bad.body...), ca2.PEM...)},
			{"after", append(slices.Clone(ca1.PEM), bad.body...)},
		}
		for _, p := range positions {
			t.Run(bad.name+"/"+p.pos, func(t *testing.T) {
				if _, parseErr := adtls.ParseCABundlePEM(p.data); parseErr == nil {
					t.Fatalf("expected ParseCABundlePEM to reject %s (%s)", bad.name, p.pos)
				}
			})
		}
	}
}

func TestPrepareTrustStrictValidation(t *testing.T) {
	ca := testpki.NewCA(t, "Strict CA")

	// RootsSystem (explicit or default) must reject non-empty Certificates.
	for _, mode := range []adtls.RootMode{"", adtls.RootsSystem} {
		if _, err := adtls.PrepareTrust(adtls.ServerTrust{
			Mode:         mode,
			Certificates: [][]byte{ca.DER},
		}); err == nil {
			t.Fatalf("expected mode %q with Certificates to be rejected", mode)
		}
	}

	// RFC 5280 root CA with KeyUsage == 0 must be accepted.
	_, _, noKUCA := makeCAWithOptions(t, "Omitted KeyUsage CA", nil, nil, func(c *x509.Certificate) {
		c.KeyUsage = 0
	})
	inputCopy := slices.Clone(noKUCA)
	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{inputCopy},
	})
	if err != nil {
		t.Fatalf("expected CA with omitted KeyUsage to be accepted: %v", err)
	}
	// Mutate caller's DER slice after PrepareTrust and confirm PreparedTrust still works.
	inputCopy[0] ^= 0xff
	if trust.CertPool() == nil {
		t.Fatal("expected non-nil CertPool")
	}

	// CA with non-zero KeyUsage lacking KeyUsageCertSign must be rejected.
	_, _, wrongKUCA := makeCAWithOptions(t, "Wrong KeyUsage CA", nil, nil, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	})
	if _, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{wrongKUCA},
	}); err == nil {
		t.Fatal("expected CA with non-zero KeyUsage lacking KeyUsageCertSign to be rejected")
	}
}

func TestLeafOnlyExpiryGraceRejectsExpiredCAAndCALeaf(t *testing.T) {
	now := time.Now().UTC()

	// 1. Expired intermediate CA must NOT be accepted under leaf expiry grace.
	rootCert, rootKey, rootDER := makeCAWithOptions(t, "Valid Root", nil, nil, nil)
	expiredIntermCert, expiredIntermKey, _ := makeCAWithOptions(t, "Expired Intermediate", rootCert, rootKey, func(c *x509.Certificate) {
		c.NotBefore = now.Add(-48 * time.Hour)
		c.NotAfter = now.Add(-1 * time.Hour)
	})
	expiredLeaf := issueServerLeaf(t, expiredIntermCert, expiredIntermKey, func(c *x509.Certificate) {
		c.NotBefore = now.Add(-24 * time.Hour)
		c.NotAfter = now.Add(-30 * time.Minute)
	})

	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:                          adtls.RootsReplace,
		Certificates:                  [][]byte{rootDER},
		ExpiredServerCertificateGrace: 6 * time.Hour,
	})
	if err != nil {
		t.Fatalf("PrepareTrust: %v", err)
	}
	if _, verifyErr := trust.VerifyPeer([]*x509.Certificate{expiredLeaf, expiredIntermCert}, testServerDNSName, now); verifyErr == nil {
		t.Fatal("expected expired intermediate CA to be rejected even within leaf expiry grace")
	}

	// 2. Expired CA leaf (IsCA == true) must NOT be accepted under leaf expiry grace.
	expiredCALeaf := issueServerLeaf(t, rootCert, rootKey, func(c *x509.Certificate) {
		c.BasicConstraintsValid = true
		c.IsCA = true
		c.NotBefore = now.Add(-24 * time.Hour)
		c.NotAfter = now.Add(-30 * time.Minute)
	})
	if _, verifyErr := trust.VerifyPeer([]*x509.Certificate{expiredCALeaf}, testServerDNSName, now); verifyErr == nil {
		t.Fatal("expected expired CA leaf to be rejected under leaf expiry grace")
	}

	// 3. Valid intermediate CA + expired non-CA leaf within grace MUST succeed.
	validIntermCert, validIntermKey, _ := makeCAWithOptions(t, "Valid Intermediate", rootCert, rootKey, nil)
	validExpiredLeaf := issueServerLeaf(t, validIntermCert, validIntermKey, func(c *x509.Certificate) {
		c.NotBefore = now.Add(-24 * time.Hour)
		c.NotAfter = now.Add(-30 * time.Minute)
	})
	info, verifyErr := trust.VerifyPeer([]*x509.Certificate{validExpiredLeaf, validIntermCert}, testServerDNSName, now)
	if verifyErr != nil {
		t.Fatalf("expected valid CA + expired non-CA leaf within grace to succeed: %v", verifyErr)
	}
	if !info.Trusted || !info.PolicyPassed || !info.ExpiryExceptionUsed || info.ExpiredLeafAge <= 0 {
		t.Fatalf("unexpected ServerVerificationInfo: %+v", info)
	}
}

func TestUnverifiableIssuerCryptographicSuppliedChain(t *testing.T) {
	now := time.Now().UTC()
	unrelatedRoot := testpki.NewCA(t, "Unrelated Root")
	trust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:                            adtls.RootsReplace,
		Certificates:                    [][]byte{unrelatedRoot.DER},
		InsecureAllowUnverifiableIssuer: true,
	})
	if err != nil {
		t.Fatalf("PrepareTrust: %v", err)
	}

	// 1. Self-signed server leaf succeeds.
	selfSigned := issueServerLeaf(t, nil, nil, nil)
	info, verifyErr := trust.VerifyPeer([]*x509.Certificate{selfSigned}, testServerDNSName, now)
	if verifyErr != nil || !info.IssuerExceptionUsed || !info.PolicyPassed {
		t.Fatalf("expected self-signed leaf to succeed under InsecureAllowUnverifiableIssuer: info=%+v err=%v", info, verifyErr)
	}

	// 2. Supplied CA + leaf succeeds.
	suppCA, suppKey, _ := makeCAWithOptions(t, "Supplied CA", nil, nil, nil)
	suppLeaf := issueServerLeaf(t, suppCA, suppKey, nil)
	info, verifyErr = trust.VerifyPeer([]*x509.Certificate{suppLeaf, suppCA}, testServerDNSName, now)
	if verifyErr != nil || !info.IssuerExceptionUsed || !info.PolicyPassed {
		t.Fatalf("expected valid supplied chain to succeed: info=%+v err=%v", info, verifyErr)
	}

	// 3. Leaf without its issuing CA (not self-signed) MUST be rejected.
	if _, verifyErr := trust.VerifyPeer([]*x509.Certificate{suppLeaf}, testServerDNSName, now); verifyErr == nil {
		t.Fatal("expected non-self-signed leaf without supplied CA to be rejected")
	}

	// 4. Tampered signature on leaf MUST be rejected even with supplied CA.
	tamperedDER := slices.Clone(suppLeaf.Raw)
	tamperedDER[len(tamperedDER)-1] ^= 0xff
	tamperedLeaf, parseErr := x509.ParseCertificate(tamperedDER)
	if parseErr != nil {
		t.Fatalf("parse tampered leaf: %v", parseErr)
	}
	if _, verifyErr := trust.VerifyPeer([]*x509.Certificate{tamperedLeaf, suppCA}, testServerDNSName, now); verifyErr == nil {
		t.Fatal("expected tampered leaf signature to be rejected under InsecureAllowUnverifiableIssuer")
	}

	// 5. Expired supplied CA MUST be rejected.
	expiredSuppCA, expiredSuppKey, _ := makeCAWithOptions(t, "Expired Supplied CA", nil, nil, func(c *x509.Certificate) {
		c.NotBefore = now.Add(-48 * time.Hour)
		c.NotAfter = now.Add(-1 * time.Hour)
	})
	leafFromExpiredCA := issueServerLeaf(t, expiredSuppCA, expiredSuppKey, nil)
	if _, verifyErr := trust.VerifyPeer([]*x509.Certificate{leafFromExpiredCA, expiredSuppCA}, testServerDNSName, now); verifyErr == nil {
		t.Fatal("expected expired supplied CA to be rejected under InsecureAllowUnverifiableIssuer")
	}

	// 6. Denied supplied root MUST NOT be bypassed by promoting supplied intermediate.
	suppRoot, suppRootKey, _ := makeCAWithOptions(t, "Denied Supplied Root", nil, nil, nil)
	suppInterm, suppIntermKey, _ := makeCAWithOptions(t, "Supplied Intermediate", suppRoot, suppRootKey, nil)
	suppIntermLeaf := issueServerLeaf(t, suppInterm, suppIntermKey, nil)
	denySuppRootTrust, denyErr := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:                            adtls.RootsReplace,
		Certificates:                    [][]byte{unrelatedRoot.DER},
		Deny:                            []adtls.CASelector{selectorForCert(t, suppRoot)},
		InsecureAllowUnverifiableIssuer: true,
	})
	if denyErr != nil {
		t.Fatalf("PrepareTrust denySuppRoot: %v", denyErr)
	}
	if _, verifyErr := denySuppRootTrust.VerifyPeer(
		[]*x509.Certificate{suppIntermLeaf, suppInterm, suppRoot},
		testServerDNSName,
		now,
	); !errors.Is(verifyErr, adtls.ErrCAPolicyRejected) {
		t.Fatalf("expected ErrCAPolicyRejected when supplied root is denied, got %v", verifyErr)
	}

	// 7. Expired leaf within grace + unknown supplied CA MUST succeed when both exceptions are enabled.
	bothTrust, bothErr := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:                            adtls.RootsReplace,
		Certificates:                    [][]byte{unrelatedRoot.DER},
		ExpiredServerCertificateGrace:   6 * time.Hour,
		InsecureAllowUnverifiableIssuer: true,
	})
	if bothErr != nil {
		t.Fatalf("PrepareTrust both exceptions: %v", bothErr)
	}
	expiredSuppLeaf := issueServerLeaf(t, suppCA, suppKey, func(c *x509.Certificate) {
		c.NotBefore = now.Add(-24 * time.Hour)
		c.NotAfter = now.Add(-30 * time.Minute)
	})
	bothInfo, bothVerifyErr := bothTrust.VerifyPeer([]*x509.Certificate{expiredSuppLeaf, suppCA}, testServerDNSName, now)
	if bothVerifyErr != nil {
		t.Fatalf("expected expired leaf within grace + supplied CA to succeed: %v", bothVerifyErr)
	}
	if !bothInfo.IssuerExceptionUsed || !bothInfo.ExpiryExceptionUsed || !bothInfo.PolicyPassed || bothInfo.ExpiredLeafAge <= 0 {
		t.Fatalf("expected both exception flags set, got %+v", bothInfo)
	}
}

func TestAnchorScopedAllowAndIntermediateDeny(t *testing.T) {
	now := time.Now().UTC()
	rootCert, rootKey, rootDER := makeCAWithOptions(t, "Root CA", nil, nil, nil)
	intermCert, intermKey, _ := makeCAWithOptions(t, "Intermediate CA", rootCert, rootKey, nil)
	leafCert := issueServerLeaf(t, intermCert, intermKey, nil)

	rootSel := selectorForCert(t, rootCert)
	intermSel := selectorForCert(t, intermCert)
	leafSel := selectorForCert(t, leafCert)

	// 1. Allow matching ONLY intermediate (not anchor) MUST be rejected.
	intermAllowTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{rootDER},
		Allow:        []adtls.CASelector{intermSel},
	})
	if err != nil {
		t.Fatalf("PrepareTrust intermAllow: %v", err)
	}
	if _, verifyErr := intermAllowTrust.VerifyPeer([]*x509.Certificate{leafCert, intermCert}, "dc01.example.test", now); !errors.Is(verifyErr, adtls.ErrCAPolicyRejected) {
		t.Fatalf("expected ErrCAPolicyRejected when Allow matches only intermediate, got %v", verifyErr)
	}

	// 2. Allow matching anchor succeeds.
	rootAllowTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{rootDER},
		Allow:        []adtls.CASelector{rootSel},
	})
	if err != nil {
		t.Fatalf("PrepareTrust rootAllow: %v", err)
	}
	if info, verifyErr := rootAllowTrust.VerifyPeer([]*x509.Certificate{leafCert, intermCert}, "dc01.example.test", now); verifyErr != nil || !info.PolicyPassed {
		t.Fatalf("expected Allow matching anchor to pass: info=%+v err=%v", info, verifyErr)
	}

	// 3. Deny matching intermediate rejects chain even when anchor is allowed.
	intermDenyTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{rootDER},
		Allow:        []adtls.CASelector{rootSel},
		Deny:         []adtls.CASelector{intermSel},
	})
	if err != nil {
		t.Fatalf("PrepareTrust intermDeny: %v", err)
	}
	if _, verifyErr := intermDenyTrust.VerifyPeer([]*x509.Certificate{leafCert, intermCert}, "dc01.example.test", now); !errors.Is(verifyErr, adtls.ErrCAPolicyRejected) {
		t.Fatalf("expected ErrCAPolicyRejected when Deny matches intermediate, got %v", verifyErr)
	}

	// 4. Deny matching non-self-signed leaf does NOT reject CA chain (non-leaf Deny).
	leafDenyTrust, err := adtls.PrepareTrust(adtls.ServerTrust{
		Mode:         adtls.RootsReplace,
		Certificates: [][]byte{rootDER},
		Deny:         []adtls.CASelector{leafSel},
	})
	if err != nil {
		t.Fatalf("PrepareTrust leafDeny: %v", err)
	}
	if info, verifyErr := leafDenyTrust.VerifyPeer([]*x509.Certificate{leafCert, intermCert}, "dc01.example.test", now); verifyErr != nil || !info.PolicyPassed {
		t.Fatalf("expected non-leaf Deny not to reject valid CA chain on leaf selector: info=%+v err=%v", info, verifyErr)
	}
}
