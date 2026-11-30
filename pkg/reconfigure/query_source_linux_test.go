//go:build linux

package reconfigure

import (
	"os"
	"strings"
	"testing"
)

func TestLinuxQueryFileSourceFingerprintAndRestartOnlyPolicy(t *testing.T) {
	path, _, body := linuxSourceFixture(t)
	policy := "identity_queries:\n  endpoints:\n    - {name: staged, kind: sssd-nss, path: /run/adbind/query/sss, profile: frozen-test}\n"
	if err := os.WriteFile(path, []byte(body+policy), 0o600); err != nil {
		t.Fatal(err)
	}
	source := LinuxFileSource(nil, path, nil, nil)
	first, err := source(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(path, []byte(body+strings.Replace(policy, "frozen-test", "other-profile", 1)), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	next, err := source(t.Context())
	if err != nil || first.Fingerprint == next.Fingerprint {
		t.Fatal("query policy omitted from source fingerprint", err)
	}
	if err := first.Config.ValidateReload(next.Config); err == nil || !strings.Contains(err.Error(), "restart required") {
		t.Fatal("query adapter topology reached live replacement", err)
	}
}
