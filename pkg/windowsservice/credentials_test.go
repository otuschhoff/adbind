package windowsservice

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/domain"
)

func TestSSPIProxyFactoryRejectsBeforeCreatingOwners(t *testing.T) {
	cfg, err := config.ParseConfigPlan(nil, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos: {credential_backend: sspi}\n"))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := prepareProxy(t.Context(), cfg, InstalledOptions{}, nil)
	if engine != nil || !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatal("unsupported backend constructed runtime owners", err)
	}
	candidate, err := prepareProxyGeneration(t.Context(), cfg, t.TempDir(), true, domain.BootstrapOptions{})
	if candidate.Close != nil || !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatal("unsupported backend acquired a generation", err)
	}
}

func TestCredentialStatusIsExplicitAndNonSecret(t *testing.T) {
	status := makeStatus("adbind", "fixture", "running", Report{
		CredentialsVerified: true,
		Policy:              &PolicyStatus{CredentialBackend: credentialbackend.Keytab, Principal: "HOST$@EXAMPLE.TEST"},
	})
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"credential_backend":"keytab"`, `"principal":"HOST$@EXAMPLE.TEST"`, `"credentials_verified":true`} {
		if !strings.Contains(string(body), expected) {
			t.Fatal("credential status lost ownership/verification", expected, string(body))
		}
	}
}
