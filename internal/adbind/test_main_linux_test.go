//go:build linux

package adbind

import (
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func liveHostTrustRequested() bool {
	return os.Getenv("ADBIND_LIVE_AD_DOMAIN") != "" ||
		os.Getenv("ADBIND_LIVE_JOINED_IDENTITY") != "" ||
		os.Getenv("ADBIND_QUERY_REHEARSAL") == "1"
}

func TestMain(m *testing.M) {
	code, err := runLinuxTests(m.Run)
	if err != nil {
		log.Printf("private offline host trust: %v", err)
		code = 1
	}
	os.Exit(code)
}

func runLinuxTests(run func() int) (_ int, err error) {
	if liveHostTrustRequested() || os.Getenv("ADBIND_L02_EXEC") == "1" {
		return run(), nil
	}
	root, err := os.MkdirTemp("", "adbind-offline-trust-")
	if err != nil {
		return 1, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(root)) }()
	fixture, err := os.OpenRoot(root)
	if err != nil {
		return 1, err
	}
	defer func() { err = errors.Join(err, fixture.Close()) }()
	if chmodErr := fixture.Chmod(".", 0o700); chmodErr != nil {
		return 1, chmodErr
	}
	for _, name := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		value, set := os.LookupEnv(name)
		defer func() {
			if set {
				err = errors.Join(err, os.Setenv(name, value))
			} else {
				err = errors.Join(err, os.Unsetenv(name))
			}
		}()
	}

	// Synthetic trust only; peer CAs remain independently generated and additive.
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "adbind offline fixture host CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(nil, template, template, key.Public(), key)
	if err != nil {
		return 1, err
	}
	bundle := filepath.Join(root, "host-ca.pem")
	if err := fixture.WriteFile("host-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return 1, err
	}
	if err := fixture.Chmod("host-ca.pem", 0o600); err != nil {
		return 1, err
	}
	// Set once before parallel tests; child daemons inherit the same private inputs.
	for name, value := range map[string]string{"SSL_CERT_FILE": bundle, "SSL_CERT_DIR": root} {
		if err := os.Setenv(name, value); err != nil {
			return 1, err
		}
	}
	return run(), nil
}

func TestLinuxOfflineHostTrustIsPrivateAndBounded(t *testing.T) {
	if liveHostTrustRequested() {
		t.Skip("authorized live/rehearsal run retains administrator host trust")
	}
	assertLinuxOfflineHostTrust(t)
}

func assertLinuxOfflineHostTrust(t *testing.T) {
	t.Helper()
	bundle, directory := os.Getenv("SSL_CERT_FILE"), os.Getenv("SSL_CERT_DIR")
	if filepath.Dir(bundle) != directory {
		t.Fatal("offline host CA inputs do not share the private owner")
	}
	for path, mode := range map[string]os.FileMode{directory: 0o700, bundle: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Fatalf("host CA input permissions %s: %v", path, info.Mode())
		}
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(bundle) {
		t.Fatalf("offline host CA snapshot is not bounded: %v %v", entries, err)
	}
	trust, err := ldaptransport.NewTrust(nil, ldaptransport.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	config, err := trust.TLSConfig("offline.example.test")
	if err != nil {
		t.Fatal(err)
	}
	fixture := openLinuxFixtureRoot(t, filepath.Dir(bundle))
	body, err := fixture.ReadFile(filepath.Base(bundle))
	if err != nil {
		t.Fatal(err)
	}
	expected := x509.NewCertPool()
	if !expected.AppendCertsFromPEM(body) || !config.RootCAs.Equal(expected) {
		t.Fatal("offline host trust included ambient certificates or lost its private CA")
	}
}

func TestLinuxOfflineHostTrustLifecycle(t *testing.T) {
	for _, name := range []string{"ADBIND_LIVE_AD_DOMAIN", "ADBIND_LIVE_JOINED_IDENTITY", "ADBIND_QUERY_REHEARSAL", "ADBIND_L02_EXEC"} {
		t.Setenv(name, "")
	}
	originalBundle, originalDirectory := os.Getenv("SSL_CERT_FILE"), os.Getenv("SSL_CERT_DIR")
	var root string
	code, err := runLinuxTests(func() int {
		root = os.Getenv("SSL_CERT_DIR")
		if root == originalDirectory || filepath.Dir(os.Getenv("SSL_CERT_FILE")) != root {
			t.Fatal("nested offline run shared its trust owner")
		}
		assertLinuxOfflineHostTrust(t)
		return 23
	})
	if err != nil || code != 23 {
		t.Fatalf("test exit status lost: %d %v", code, err)
	}
	if _, statErr := os.Stat(root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("private trust survived its owner: %v", statErr)
	}
	if os.Getenv("SSL_CERT_FILE") != originalBundle || os.Getenv("SSL_CERT_DIR") != originalDirectory {
		t.Fatal("offline run failed to restore inherited trust inputs")
	}
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	ran := false
	code, err = runLinuxTests(func() int { ran = true; return 0 })
	if err == nil || code != 1 || ran {
		t.Fatalf("failed trust setup ran tests or hid failure: %d %v ran=%t", code, err, ran)
	}
}

func TestLinuxExternalRunsPreserveHostTrust(t *testing.T) {
	for _, name := range []string{"ADBIND_LIVE_AD_DOMAIN", "ADBIND_LIVE_JOINED_IDENTITY", "ADBIND_QUERY_REHEARSAL", "ADBIND_L02_EXEC"} {
		t.Setenv(name, "")
	}
	bundle, directory := os.Getenv("SSL_CERT_FILE"), os.Getenv("SSL_CERT_DIR")
	for _, name := range []string{"ADBIND_LIVE_AD_DOMAIN", "ADBIND_LIVE_JOINED_IDENTITY", "ADBIND_QUERY_REHEARSAL", "ADBIND_L02_EXEC"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "1")
			code, err := runLinuxTests(func() int {
				if os.Getenv("SSL_CERT_FILE") != bundle || os.Getenv("SSL_CERT_DIR") != directory {
					t.Fatal("external qualification replaced administrator trust")
				}
				return 24
			})
			if code != 24 || err != nil {
				t.Fatalf("external test status changed: %d %v", code, err)
			}
		})
	}
}
