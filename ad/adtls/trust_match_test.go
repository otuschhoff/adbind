package adtls_test

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/internal/testpki"
)

func TestPreparedTrustMatches(t *testing.T) {
	t.Parallel()

	caA := testpki.NewCA(t, "Match CA A")
	caB := testpki.NewCA(t, "Match CA B")
	selA := adtls.CASelector{Kind: adtls.CACertificateSHA256, Digest: sha256.Sum256(caA.Cert.Raw)}
	selB := adtls.CASelector{Kind: adtls.CASPKISHA256, Digest: sha256.Sum256(caB.Cert.RawSubjectPublicKeyInfo)}

	policy := adtls.ServerTrust{
		Mode:                            adtls.RootsReplace,
		Certificates:                    [][]byte{caA.Cert.Raw},
		Allow:                           []adtls.CASelector{selA},
		Deny:                            []adtls.CASelector{selB},
		ExpiredServerCertificateGrace:   time.Hour,
		InsecureAllowUnverifiableIssuer: true,
	}
	prepared, err := adtls.PrepareTrust(policy)
	if err != nil {
		t.Fatalf("PrepareTrust: %v", err)
	}
	if !prepared.Matches(policy) {
		t.Fatal("expected PreparedTrust.Matches(identical policy) = true")
	}

	var nilPrepared *adtls.PreparedTrust
	if nilPrepared.Matches(policy) {
		t.Fatal("expected nil PreparedTrust.Matches = false")
	}

	// Changing any field must return false.
	diffCert := policy
	diffCert.Certificates = [][]byte{caB.Cert.Raw}
	if prepared.Matches(diffCert) {
		t.Fatal("expected different certificate DER to mismatch")
	}
	diffAllow := policy
	diffAllow.Allow = nil
	if prepared.Matches(diffAllow) {
		t.Fatal("expected different Allow list to mismatch")
	}
	diffDeny := policy
	diffDeny.Deny = nil
	if prepared.Matches(diffDeny) {
		t.Fatal("expected different Deny list to mismatch")
	}
	diffGrace := policy
	diffGrace.ExpiredServerCertificateGrace = 2 * time.Hour
	if prepared.Matches(diffGrace) {
		t.Fatal("expected different grace duration to mismatch")
	}
	diffUnverified := policy
	diffUnverified.InsecureAllowUnverifiableIssuer = false
	if prepared.Matches(diffUnverified) {
		t.Fatal("expected different InsecureAllowUnverifiableIssuer to mismatch")
	}
	diffMode := policy
	diffMode.Mode = adtls.RootsAppend
	if prepared.Matches(diffMode) {
		t.Fatal("expected different RootMode to mismatch")
	}

	// Empty Mode normalizes to RootsSystem.
	sysPrepared, err := adtls.PrepareTrust(adtls.ServerTrust{})
	if err != nil {
		t.Fatalf("PrepareTrust(system): %v", err)
	}
	if !sysPrepared.Matches(adtls.ServerTrust{Mode: adtls.RootsSystem}) || !sysPrepared.Matches(adtls.ServerTrust{}) {
		t.Fatal("expected empty Mode and RootsSystem to match")
	}
}

func TestCertificateAndVerificationJSONTags(t *testing.T) {
	t.Parallel()

	certRaw, err := json.Marshal(adtls.CertificateInfo{
		Subject:              "CN=mail.example.test",
		Issuer:               "CN=CA",
		SHA256:               "abcd",
		NotBefore:            time.Unix(0, 0).UTC(),
		NotAfter:             time.Unix(3600, 0).UTC(),
		PublicKeyAlgorithm:   "ECDSA",
		SignatureAlgorithm:   "ECDSA-SHA256",
		PublicKey:            "P-256",
		ClassicalKeyStrength: 128,
	})
	if err != nil {
		t.Fatalf("marshal CertificateInfo: %v", err)
	}
	var certMap map[string]any
	if unmarshalErr := json.Unmarshal(certRaw, &certMap); unmarshalErr != nil {
		t.Fatalf("unmarshal CertificateInfo: %v", unmarshalErr)
	}
	for _, key := range []string{
		"subject", "issuer", "sha256", "not_before", "not_after",
		"public_key_algorithm", "signature_algorithm", "public_key", "classical_key_strength_bits",
	} {
		if _, ok := certMap[key]; !ok {
			t.Fatalf("CertificateInfo JSON missing key %q: %s", key, certRaw)
		}
	}

	verifyRaw, err := json.Marshal(adtls.ServerVerificationInfo{
		RootMode:                  adtls.RootsReplace,
		AnchorSHA256:              "ef01",
		Trusted:                   true,
		PolicyPassed:              true,
		AllowConfigured:           true,
		DenyConfigured:            false,
		ExpiryGrace:               time.Minute,
		ExpiredLeafAge:            time.Second,
		IssuerExceptionConfigured: false,
		ExpiryExceptionUsed:       true,
		IssuerExceptionUsed:       false,
	})
	if err != nil {
		t.Fatalf("marshal ServerVerificationInfo: %v", err)
	}
	var verifyMap map[string]any
	if unmarshalErr := json.Unmarshal(verifyRaw, &verifyMap); unmarshalErr != nil {
		t.Fatalf("unmarshal ServerVerificationInfo: %v", unmarshalErr)
	}
	for _, key := range []string{
		"root_mode", "anchor_sha256", "trusted_issuer", "policy_passed",
		"ca_allow_configured", "ca_deny_configured", "expiry_grace_nanoseconds",
		"expired_leaf_age_nanoseconds", "issuer_exception_configured",
		"expiry_exception_used", "issuer_exception_used",
	} {
		if _, ok := verifyMap[key]; !ok {
			t.Fatalf("ServerVerificationInfo JSON missing key %q: %s", key, verifyRaw)
		}
	}
}
