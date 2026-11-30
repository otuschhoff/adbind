package reconfigure

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
)

func TestSSPISourceRejectsBeforeInputRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos: {credential_backend: sspi}\nldap: {tls_ca_file: nonexistent-private-ca.pem}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, override := range []func(*config.Config){nil, func(cfg *config.Config) { cfg.Kerberos.Keytab = "nonexistent-private.keytab" }} {
		snapshot, err := FileSource(nil, path, override, nil)(t.Context())
		if snapshot.Config != nil || err == nil || (override == nil && !errors.Is(err, credentialbackend.ErrUnavailable)) {
			t.Fatal("SSPI source attempted private inputs or accepted overrides", err)
		}
	}
}
