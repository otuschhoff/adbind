//go:build !windows

package ldaptransport

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
)

func TestFreshHostBundleAndDirectoryTrustAreAdditive(t *testing.T) {
	root := t.TempDir()
	bundle, directory := filepath.Join(root, "system.pem"), filepath.Join(root, "certs")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	fileAuthority, directoryAuthority := testcert.NewAuthority(t, nil), testcert.NewAuthority(t, nil)
	for name, body := range map[string][]byte{bundle: fileAuthority.PEM(), filepath.Join(directory, "enterprise.pem"): directoryAuthority.PEM()} {
		if err := os.WriteFile(name, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SSL_CERT_FILE", bundle)
	t.Setenv("SSL_CERT_DIR", directory)
	additional := testcert.NewAuthority(t, nil)
	trust, err := NewTrustFromPEM(Policy{CAFile: "additional.pem"}, additional.PEM())
	if err != nil {
		t.Fatal(err)
	}
	for _, authority := range []*testcert.Authority{fileAuthority, directoryAuthority, additional} {
		if _, err := authority.Server(t, "dc.example.test", nil).Leaf.Verify(x509.VerifyOptions{Roots: trust.roots, DNSName: "dc.example.test"}); err != nil {
			t.Fatal("host and additional CA trust did not remain additive", err)
		}
	}
	before := trust.Fingerprint()
	replacement := testcert.NewAuthority(t, nil)
	if err := os.WriteFile(bundle, replacement.PEM(), 0600); err != nil {
		t.Fatal(err)
	}
	next, err := NewTrustFromPEM(Policy{CAFile: "additional.pem"}, additional.PEM())
	if err != nil || before == next.Fingerprint() {
		t.Fatal("changed host CA bytes retained cached trust identity", err)
	}
	if _, err := replacement.Server(t, "dc.example.test", nil).Leaf.Verify(x509.VerifyOptions{Roots: trust.roots}); err == nil {
		t.Fatal("host CA replacement mutated old generation")
	}
	t.Setenv("SSL_CERT_FILE", filepath.Join(root, "missing.pem"))
	if _, err := NewTrust(Policy{}); err == nil {
		t.Fatal("missing explicit host trust input silently fell back")
	}
}
