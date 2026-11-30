package windowsinstall

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func qualifyNativeObsoleteInputs(t *testing.T, opts Options, paths windowsplatform.Paths, fixtureRoot, body string) {
	t.Helper()
	sid, err := windowsplatform.ServiceSID(opts.Name)
	if err != nil {
		t.Fatal(err)
	}
	n := nativeInstall{plan: &Plan{Paths: paths}, next: installation{SID: sid}}
	public, err := n.readManaged(filepath.Join(filepath.Dir(paths.Keytab), "ldap-server.crt"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(public)
	private, err := n.readManaged(filepath.Join(filepath.Dir(paths.Keytab), "ldap-server.key"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	cert, key := filepath.Join(fixtureRoot, "optional.pem"), filepath.Join(fixtureRoot, "optional.key")
	if err := errors.Join(os.WriteFile(cert, public, 0o600), os.WriteFile(key, private, 0o600)); err != nil {
		t.Fatal(err)
	}
	originalConfig := opts.Config
	opts.Config = filepath.Join(fixtureRoot, "optional.yaml")
	// Disabled TLS syslog copies explicit inputs but never contacts a collector.
	if err := os.WriteFile(opts.Config, []byte(body+"logging:\n  syslog:\n    enabled: false\n    transport: tls\n    tls_certificate: '"+cert+"'\n    tls_private_key: '"+key+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := enableNative(t.Context(), nil, opts, paths, nil); err != nil {
		t.Fatal("install optional inputs", err)
	}
	before := captureNativeInstallation(t, opts.Name, paths)
	opts.Config = originalConfig
	cause := errors.New("obsolete input removal failure")
	for _, base := range []string{"syslog-client.pem", "syslog-client.key"} {
		t.Run("obsolete-rollback-"+base, func(t *testing.T) {
			_, err := enableNative(t.Context(), nil, opts, paths, func(stage string) error {
				if stage == "remove-file:"+base {
					return cause
				}
				return nil
			})
			var incomplete *RollbackError
			if !errors.Is(err, cause) || errors.As(err, &incomplete) {
				t.Fatal("obsolete input rollback failed", err)
			}
			assertNativeInstallation(t, before, captureNativeInstallation(t, opts.Name, paths))
		})
	}
	if _, err := enableNative(t.Context(), nil, opts, paths, nil); err != nil {
		t.Fatal("remove obsolete inputs", err)
	}
	for _, base := range []string{"syslog-client.pem", "syslog-client.key"} {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(paths.Keytab), base)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("obsolete TLS input survived successful update", err)
		}
	}
}
