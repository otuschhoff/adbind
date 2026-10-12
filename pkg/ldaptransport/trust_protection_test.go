package ldaptransport

import (
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
)

func TestProtectionCopyPreservesVerifiedUserTrust(t *testing.T) {
	ca := testcert.NewAuthority(t, nil)
	original, err := NewTrustFromPEM(Policy{Protection: "tls", Revocation: "none"}, ca.PEM())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := original.WithProtection("gss_seal")
	if err != nil {
		t.Fatal(err)
	}
	if sealed == original || sealed.Policy().Protection != "gss_seal" || original.Policy().Protection != "tls" ||
		sealed.Fingerprint() != original.Fingerprint() || sealed.revocation != original.revocation {
		t.Fatal("machine protection changed its parent trust")
	}
	certificate := ca.Server(t, "dc.example.test", nil)
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, ca.Certificate}}
	for _, trust := range []*Trust{original, sealed} {
		cfg, err := trust.TLSConfig("dc.example.test")
		if err != nil || cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS12 || cfg.VerifyConnection(state) != nil {
			t.Fatal("machine policy disabled verified TLS for independent password channels", err)
		}
		bad := ca.Server(t, "wrong.example.test", nil)
		state.PeerCertificates[0] = bad.Leaf
		if cfg.VerifyConnection(state) == nil {
			t.Fatal("wrong SAN accepted")
		}
		state.PeerCertificates[0] = certificate.Leaf
	}
	for _, invalid := range []string{"tls_gss_seal", "plain", "ntlm"} {
		if _, err := original.WithProtection(invalid); err == nil {
			t.Fatal("unsafe protection copy accepted", invalid)
		}
	}
	if _, err := (*Trust)(nil).WithProtection("tls"); err == nil {
		t.Fatal("missing trust accepted")
	}
}
