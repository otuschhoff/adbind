//go:build !windows

package ldaptransport

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestFreshHostBundleAndDirectoryTrustAreAdditive(t *testing.T) {
	root := t.TempDir()
	bundle, directory := filepath.Join(root, "system.pem"), filepath.Join(root, "certs")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	fileAuthority, directoryAuthority := newTestAuthority(t, nil), newTestAuthority(t, nil)
	for name, body := range map[string][]byte{bundle: fileAuthority.PEM(), filepath.Join(directory, "enterprise.pem"): directoryAuthority.PEM()} {
		if err := os.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SSL_CERT_FILE", bundle)
	t.Setenv("SSL_CERT_DIR", directory)
	additional := newTestAuthority(t, nil)
	trust, err := NewTrustFromPEM(Policy{CAFile: "additional.pem"}, additional.PEM())
	if err != nil {
		t.Fatal(err)
	}
	for _, authority := range []*testAuthority{fileAuthority, directoryAuthority, additional} {
		if _, verifyErr := authority.Server(t, "dc.example.test", nil).Leaf.Verify(x509.VerifyOptions{Roots: trust.roots, DNSName: "dc.example.test"}); verifyErr != nil {
			t.Fatal("host and additional CA trust did not remain additive", verifyErr)
		}
	}
	before := trust.Fingerprint()
	replacement := newTestAuthority(t, nil)
	if writeErr := os.WriteFile(bundle, replacement.PEM(), 0o600); writeErr != nil {
		t.Fatal(writeErr)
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

	// Dangling symlinks in default (non-explicit) CA directories are skipped with a diagnostic,
	// while explicit SSL_CERT_DIR remains strict.
	dangling := filepath.Join(directory, "broken.pem")
	if err := os.Symlink(filepath.Join(root, "nonexistent.pem"), dangling); err != nil {
		t.Fatal(err)
	}
	warned := false
	if err := loadHostCAEntry(dangling, false, func(string, ...any) { warned = true }, func(string, bool) error {
		t.Fatal("dangling symlink must not be passed to add")
		return nil
	}); err != nil || !warned {
		t.Fatalf("default-dir dangling symlink = (%v, warned=%v), want (nil, true)", err, warned)
	}
	if err := loadHostCAEntry(dangling, true, nil, func(string, bool) error { return nil }); err == nil {
		t.Fatal("explicit SSL_CERT_DIR must reject dangling symlink")
	}
}
