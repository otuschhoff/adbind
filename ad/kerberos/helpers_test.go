package kerberos_test

import (
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/ad/internal/testpki"
	"github.com/otuschhoff/adbind/ad/kerberos"
)

func TestResolveFileCCacheFlag(t *testing.T) {
	t.Parallel()

	// Relative bare path and FILE: relative path are resolved via filepath.Abs.
	got, err := kerberos.ResolveFileCCacheFlag("rel.ccache")
	if err != nil {
		t.Fatalf("ResolveFileCCacheFlag(rel.ccache): %v", err)
	}
	want, err := filepath.Abs("rel.ccache")
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	gotFile, err := kerberos.ResolveFileCCacheFlag("FILE:sub/rel.ccache")
	if err != nil {
		t.Fatalf("ResolveFileCCacheFlag(FILE:sub/rel.ccache): %v", err)
	}
	wantSub, err := filepath.Abs("sub/rel.ccache")
	if err != nil {
		t.Fatal(err)
	}
	if gotFile != wantSub {
		t.Fatalf("got %q, want %q", gotFile, wantSub)
	}

	// Unsupported schemes and NUL bytes remain fail-closed.
	for _, bad := range []string{"DIR:/tmp/cc", "KCM:1000", "MEMORY:test", "FILE:", "bad\x00path"} {
		if _, badErr := kerberos.ResolveFileCCacheFlag(bad); !errors.Is(badErr, kerberos.ErrCCacheDestination) {
			t.Fatalf("ResolveFileCCacheFlag(%q) err = %v, want ErrCCacheDestination", bad, badErr)
		}
	}
}

func TestConfigurePKINIT(t *testing.T) {
	t.Parallel()

	ca := testpki.NewCA(t, "PKINIT Helper CA")
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	opts := kerberos.Options{ClientCertificate: &tls.Certificate{}}
	if err := kerberos.ConfigurePKINIT(&opts, "client.pem", "client.key", caPath); err != nil {
		t.Fatalf("ConfigurePKINIT: %v", err)
	}
	if !filepath.IsAbs(opts.ClientCertFile) || !filepath.IsAbs(opts.ClientKeyFile) || opts.PKINITTrust == nil || opts.ClientCertificate != nil {
		t.Fatalf("unexpected configured PKINIT options: %+v", opts)
	}

	// NUL bytes in paths are rejected without modifying opts.
	var nulOpts kerberos.Options
	if err := kerberos.ConfigurePKINIT(&nulOpts, "client\x00.pem", "client.key", ""); err == nil {
		t.Fatal("expected NUL byte in certFile to fail ConfigurePKINIT")
	}

	// Validation errors leave opts unmodified.
	var untouched kerberos.Options
	if err := kerberos.ConfigurePKINIT(&untouched, "client.pem", "client.key", filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("expected missing CA file to fail ConfigurePKINIT")
	}
	if untouched.ClientCertFile != "" || untouched.ClientKeyFile != "" || untouched.PKINITTrust != nil {
		t.Fatalf("ConfigurePKINIT mutated opts on error: %+v", untouched)
	}
	if err := kerberos.ConfigurePKINIT(nil, "a", "b", ""); err == nil {
		t.Fatal("expected nil opts to fail")
	}
	if err := kerberos.ConfigurePKINIT(&untouched, "", "b", ""); err == nil {
		t.Fatal("expected empty certFile to fail")
	}
}

func TestOptionsSourcePath(t *testing.T) {
	t.Parallel()

	opts := kerberos.Options{
		Keytab:         "/etc/app.keytab",
		CCache:         "/tmp/krb5cc_1000",
		ClientCertFile: "/etc/pkinit.pem",
	}
	cases := []struct {
		source kerberos.Source
		want   string
	}{
		{kerberos.SourceKeytab, "/etc/app.keytab"},
		{kerberos.SourceCCache, "/tmp/krb5cc_1000"},
		{kerberos.SourcePKINIT, "/etc/pkinit.pem"},
		{kerberos.SourceAuto, ""},
		{kerberos.SourceSSPI, ""},
		{kerberos.SourcePassword, ""},
		{kerberos.Source("unknown"), ""},
	}
	for _, tc := range cases {
		if got := opts.SourcePath(tc.source); got != tc.want {
			t.Fatalf("SourcePath(%q) = %q, want %q", tc.source, got, tc.want)
		}
	}
}

func TestValidateRealmAndSPN(t *testing.T) {
	t.Parallel()

	realm, err := kerberos.ValidateRealm(" example.test ")
	if err != nil || realm != "EXAMPLE.TEST" {
		t.Fatalf("ValidateRealm = (%q, %v)", realm, err)
	}
	for _, bad := range []string{"", " ", "BAD/REALM", "BAD@REALM", "BAD\nREALM", "BAD REALM"} {
		if _, badErr := kerberos.ValidateRealm(bad); badErr == nil {
			t.Fatalf("expected ValidateRealm(%q) to fail", bad)
		}
	}

	spn, err := kerberos.ValidateSPN(" smtp/mail.example.test ")
	if err != nil || spn != "smtp/mail.example.test" {
		t.Fatalf("ValidateSPN = (%q, %v)", spn, err)
	}
	for _, bad := range []string{"", " ", "smtp/bad\r\n", "smtp/bad\x00"} {
		if _, badErr := kerberos.ValidateSPN(bad); badErr == nil {
			t.Fatalf("expected ValidateSPN(%q) to fail", bad)
		}
	}
}

func TestTicketMetadataAssessStrengthAndSSPI(t *testing.T) {
	t.Parallel()

	modern := kerberos.TicketMetadata{
		TicketEncryption: kerberos.EnctypeMetadata{
			ID:             kerberos.MetadataField[int32]{Value: 18, Available: true},
			NominalKeyBits: kerberos.MetadataField[int]{Value: 256, Available: true},
		},
		SessionKey: kerberos.EnctypeMetadata{
			ID:             kerberos.MetadataField[int32]{Value: 17, Available: true},
			NominalKeyBits: kerberos.MetadataField[int]{Value: 128, Available: true},
		},
	}
	assessed := modern.AssessStrength()
	if assessed.TicketBits != 256 || assessed.SessionKeyBits != 128 || assessed.OverallBits != 128 {
		t.Fatalf("AssessStrength = %+v", assessed)
	}
	if modern.HasSSPIContext() {
		t.Fatal("expected HasSSPIContext() = false for non-SSPI metadata")
	}
	sspiMeta := kerberos.TicketMetadata{
		TicketEncryption: kerberos.EnctypeMetadata{
			ID: kerberos.MetadataField[int32]{Reason: kerberos.MetadataOSUnavailable},
		},
	}
	if !sspiMeta.HasSSPIContext() {
		t.Fatal("expected HasSSPIContext() = true for OS-unavailable ticket metadata")
	}
}
