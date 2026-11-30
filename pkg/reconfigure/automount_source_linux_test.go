//go:build linux

package reconfigure

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAutomountEffectivePageSizeChangesSourceFingerprint(t *testing.T) {
	root := t.TempDir()
	path, keytab := filepath.Join(root, "config.yaml"), filepath.Join(root, "synthetic.keytab")
	if err := os.WriteFile(keytab, []byte("synthetic input"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := FileSource(nil, path, nil, nil)
	base := "domain: {dns_domain: example.test}\nkerberos: {keytab: '" + keytab + "', principal: 'MACHINE$@EXAMPLE.TEST'}\n" +
		"automount_sync: {enabled: true, base_dn: 'OU=Maps,DC=example,DC=test', allowed_mount_roots: [/srv]}\n"
	write := func(fields string) Snapshot {
		t.Helper()
		if err := os.WriteFile(path, []byte(base+fields), 0o600); err != nil {
			t.Fatal(err)
		}
		snapshot, err := source(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	omitted, explicit := write(""), write("ldap: {page_size: 1000}\n")
	if omitted.Config.LDAP.PageSize != explicit.Config.LDAP.PageSize || omitted.Fingerprint == explicit.Fingerprint {
		t.Fatal("derived page size disappeared from fingerprint despite different effective read budgets")
	}
	if err := omitted.Config.ValidateReload(explicit.Config); err != nil {
		t.Fatal("existing reloadable LDAP paging became restart-only", err)
	}
	if repeated := write(""); repeated.Fingerprint != omitted.Fingerprint {
		t.Fatal("equivalent policy fingerprint is unstable")
	}
	if err := os.WriteFile(keytab, []byte("synthetic rotated input"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotated, err := source(t.Context())
	if err != nil || rotated.Fingerprint == omitted.Fingerprint || omitted.Config.ValidateReload(rotated.Config) != nil {
		t.Fatal("same-account credential rotation lost reload support", err)
	}
}
