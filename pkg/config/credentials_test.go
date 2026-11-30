package config

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
)

func TestCredentialBackendPlanningAndRuntime(t *testing.T) {
	for _, fields := range []string{"", "kerberos: {credential_backend: keytab}\n"} {
		cfg := windowsPlan(t, fields)
		settings, err := cfg.EffectiveWindowsSettings()
		if err != nil || settings.CredentialBackend != credentialbackend.Keytab || cfg.RequireCredentialBackend() != nil {
			t.Fatal("keytab default changed", settings, err)
		}
		body, err := json.Marshal(settings)
		if err != nil || !strings.Contains(string(body), `"credential_backend":"keytab"`) {
			t.Fatal("effective status omitted backend", string(body), err)
		}
	}
	cfg := windowsPlan(t, "kerberos: {credential_backend: sspi}\n")
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil || settings.CredentialBackend != credentialbackend.SSPI || settings.KeytabPath != "" {
		t.Fatal("SSPI plan inherited keytab", settings, err)
	}
	for _, err := range []error{cfg.RequireCredentialBackend(), cfg.RequireSupportedRuntime(), cfg.Validate()} {
		if !errors.Is(err, credentialbackend.ErrUnavailable) {
			t.Fatal("SSPI runtime did not fail explicitly", err)
		}
	}
	if _, _, err := cfg.ResolveWindowsPrincipal("HOST", nil); !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatal("SSPI invoked keytab principal selection", err)
	}
}

func TestCredentialBackendRejectsIncompatibleConfiguration(t *testing.T) {
	for _, fields := range []string{
		"kerberos: {credential_backend: unknown}\n",
		"kerberos: {credential_backend: ''}\n",
		"kerberos: {credential_backend: null}\n",
		"kerberos: {credential_backend: true}\n",
		"kerberos: {credential_backend: sspi, keytab: secret.keytab}\n",
		"kerberos: {credential_backend: sspi, principal: 'HOST$@EXAMPLE.TEST'}\n",
		"kerberos: {credential_backend: sspi}\nldap: {bind_dn: synthetic, bind_password: synthetic}\n",
	} {
		if _, err := ParseConfigPlan(nil, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\n"+fields)); err == nil {
			t.Fatal("accepted invalid credential policy", fields)
		}
	}
	for _, backend := range []string{"sspi", "''", "null", "true", "unknown"} {
		if _, err := ParseConfigPlan(nil, []byte("domain: {dns_domain: example.test}\nkerberos: {credential_backend: "+backend+"}\n")); err == nil {
			t.Fatal("Linux accepted invalid backend", backend)
		}
	}
}

func TestWindowsMachineIdentityRequiresRestart(t *testing.T) {
	cfg := windowsPlan(t, "kerberos: {principal: 'HOST$@EXAMPLE.TEST'}\n")
	for _, mutate := range []func(*Config){
		func(next *Config) { next.Kerberos.CredentialBackend = "sspi"; next.Kerberos.Principal = "" },
		func(next *Config) { next.Kerberos.Principal = "OTHER$@EXAMPLE.TEST" },
	} {
		next := cfg.Snapshot()
		mutate(next)
		if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("credential switch was treated as hot reload", err)
		}
		if cfg.Kerberos.Principal != "HOST$@EXAMPLE.TEST" || cfg.CredentialBackend() != credentialbackend.Keytab {
			t.Fatal("candidate mutated active identity")
		}
	}
}
