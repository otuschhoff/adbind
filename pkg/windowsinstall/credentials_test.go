package windowsinstall

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
)

func TestCredentialManifestMigrationAndDowngrade(t *testing.T) {
	cfg, err := config.ParseConfigPlan(nil, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos: {principal: 'HOST$@EXAMPLE.TEST'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	identity := cfg.MachineIdentity()
	for _, stored := range []*credentialbackend.Identity{nil, &identity} {
		if err := validateCredentialManifest(stored, cfg); err != nil {
			t.Fatal("legacy or owned keytab install rejected", err)
		}
	}
	for _, stored := range []credentialbackend.Identity{
		{Backend: "unknown", Principal: identity.Principal},
		{Backend: credentialbackend.SSPI, Principal: identity.Principal},
		{Backend: credentialbackend.Keytab, Principal: "OTHER$@EXAMPLE.TEST"},
		{Backend: credentialbackend.Keytab},
		{Principal: identity.Principal},
	} {
		if err := validateCredentialManifest(&stored, cfg); err == nil {
			t.Fatal("downgrade or identity mismatch accepted", stored)
		}
	}
	cfg.Kerberos.CredentialBackend, cfg.Kerberos.Principal = "sspi", ""
	if err := validateCredentialManifest(nil, cfg); !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatal("legacy manifest hid unsupported backend", err)
	}
}

func TestSSPIInstallRejectsBeforePrivateInputRead(t *testing.T) {
	for _, override := range []string{"none", "keytab", "principal"} {
		opts, paths, _ := planFixture(t, "kerberos: {credential_backend: sspi}\n")
		if override != "keytab" {
			opts.Keytab = ""
		}
		if override == "principal" {
			opts.Principal = "HOST$@EXAMPLE.TEST"
		}
		reads := 0
		plan, err := Prepare(nil, opts, paths, "HOST", func(string, int64) ([]byte, error) {
			reads++
			t.Error("SSPI installation read a keytab or executable")
			return nil, errors.New("unexpected read")
		})
		if plan != nil || err == nil || reads != 0 || (override == "none" && !errors.Is(err, credentialbackend.ErrUnavailable)) {
			t.Fatal("SSPI installation did not fail before acquisition", err, reads)
		}
	}
}
