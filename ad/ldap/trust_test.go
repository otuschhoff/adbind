package ldap_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/ad/internal/testldap"
	"github.com/otuschhoff/adbind/ad/ldap"
)

func TestTrustDiagnosticsPreserveSnapshot(t *testing.T) {
	t.Parallel()

	body := testldap.New(t, nil).CA
	path := filepath.Join(t.TempDir(), "additional.pem")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	policy := ldap.TrustPolicy{Protection: "tls", CAFile: path, Revocation: "strict"}
	baseline, err := ldap.NewTrust(policy)
	if err != nil {
		t.Fatal(err)
	}
	// A host may legitimately emit platform-specific warnings while loading trust.
	warnf := func(string, ...any) {}
	fromFile, err := ldap.NewTrustWithDiagnostics(policy, warnf)
	if err != nil || fromFile == nil || !fromFile.Matches(policy) || fromFile.Fingerprint() != baseline.Fingerprint() {
		t.Fatalf("diagnostic file load changed trust: %v", err)
	}

	if removeErr := os.Remove(path); removeErr != nil {
		t.Fatal(removeErr)
	}
	fromPEM, err := ldap.NewTrustFromPEMWithDiagnostics(policy, body, warnf)
	if err != nil || fromPEM == nil || !fromPEM.Matches(policy) || fromPEM.Fingerprint() != baseline.Fingerprint() {
		t.Fatalf("diagnostic PEM load changed trust or reopened the file: %v", err)
	}
	quiet, err := ldap.NewTrustFromPEMWithDiagnostics(policy, body, nil)
	if err != nil || quiet == nil || quiet.Fingerprint() != fromPEM.Fingerprint() {
		t.Fatalf("nil diagnostic changed trust: %v", err)
	}
}

func TestTrustDiagnosticsPreserveFatalErrors(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "missing.pem")
	warnf := func(string, ...any) { t.Error("fatal validation or file error was reported as a warning") }
	policy := ldap.TrustPolicy{CAFile: path, Protection: "invalid"}
	if trust, err := ldap.NewTrustWithDiagnostics(policy, warnf); trust != nil || !errors.Is(err, ldap.ErrUnsupportedProtection) {
		t.Fatalf("file load did not reject policy before opening the file: %v", err)
	}
	if trust, err := ldap.NewTrustFromPEMWithDiagnostics(policy, nil, warnf); trust != nil || !errors.Is(err, ldap.ErrUnsupportedProtection) {
		t.Fatalf("PEM load did not reject policy before processing the bytes: %v", err)
	}
	policy.Protection = "tls"
	if trust, err := ldap.NewTrustWithDiagnostics(policy, warnf); trust != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file load did not preserve the missing-file error: %v", err)
	}
	if trust, err := ldap.NewTrustFromPEMWithDiagnostics(policy, []byte("not PEM"), nil); trust != nil || err == nil {
		t.Fatal("PEM load accepted an invalid additional CA bundle")
	}
}
