package ldap_test

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/ldap"
)

func TestValidateTrustPolicy(t *testing.T) {
	t.Parallel()

	if err := ldap.ValidateTrustPolicy(ldap.TrustPolicy{
		Protection: "tls",
		Revocation: "strict",
		CAFile:     t.TempDir(), // Opening this directory as a CA file would fail.
	}); err != nil {
		t.Fatalf("validate supported policy without loading the CA file: %v", err)
	}
	err := ldap.ValidateTrustPolicy(ldap.TrustPolicy{Protection: "tls_gss_seal"})
	if !errors.Is(err, ldap.ErrUnsupportedProtection) {
		t.Fatalf("invalid protection error: %v", err)
	}
	if err := ldap.ValidateTrustPolicy(ldap.TrustPolicy{Revocation: "invalid"}); err == nil {
		t.Fatal("invalid revocation mode was accepted")
	}
}
