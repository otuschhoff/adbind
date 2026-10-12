//go:build linux

package reconfigure

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func linuxSourceFixture(t *testing.T) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	path, key := filepath.Join(root, "config.yaml"), filepath.Join(root, "machine.keytab")
	writeWindowsTestKeytab(t, key, "MACHINE$", "synthetic-first")
	body := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: true}\n"+
		"kerberos: {keytab: '%s', principal: 'MACHINE$@EXAMPLE.TEST'}\n", key)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path, key, body
}

func TestLinuxFileSourceValidatesPrivateIdentityAndRotation(t *testing.T) {
	path, key, body := linuxSourceFixture(t)
	source := LinuxFileSource(path, nil, nil)
	first, err := source(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	writeWindowsTestKeytab(t, key, "MACHINE$", "synthetic-second")
	second, err := source(t.Context())
	if err != nil || second.Fingerprint == first.Fingerprint || second.RestartFingerprint != first.RestartFingerprint {
		t.Fatal("same-account rotation not eligible", err)
	}
	if err := first.Config.ValidateReload(second.Config); err != nil {
		t.Fatal(err)
	}
	writeWindowsTestKeytab(t, key, "OTHER$", "synthetic-third")
	if _, err := source(t.Context()); err == nil {
		t.Fatal("keytab lacking the approved principal accepted")
	}
	writeWindowsTestKeytab(t, key, "MACHINE$", "synthetic-first")
	for _, mode := range []os.FileMode{0640, 0644, 0660} {
		if err := os.Chmod(key, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := source(t.Context()); err == nil {
			t.Fatal("excessive keytab permissions accepted", mode)
		}
	}
	os.Chmod(key, 0600)
	os.WriteFile(path, []byte(strings.Replace(body, "MACHINE$@EXAMPLE.TEST", "OTHER$@EXAMPLE.TEST", 1)), 0600)
	writeWindowsTestKeytab(t, key, "OTHER$", "synthetic-third")
	replacement, err := source(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Config.ValidateReload(replacement.Config); err == nil {
		t.Fatal("machine-account replacement did not require restart")
	}
}

func TestLinuxSourceTracksEnabledTLSAndRejectsRedirectedInputs(t *testing.T) {
	path, key, body := linuxSourceFixture(t)
	root := filepath.Dir(path)
	certificate, private := filepath.Join(root, "server.pem"), filepath.Join(root, "server-key.pem")
	os.WriteFile(certificate, []byte("synthetic-public-certificate-1"), 0644)
	os.WriteFile(private, []byte("synthetic-private-key-1"), 0600)
	body += fmt.Sprintf("listeners: {ldap: {enabled: true, tls_certificate: '%s', tls_private_key: '%s'}}\n", certificate, private)
	os.WriteFile(path, []byte(body), 0600)
	source := LinuxFileSource(path, nil, nil)
	first, err := source(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(certificate, []byte("synthetic-public-certificate-2"), 0644)
	second, err := source(t.Context())
	if err != nil || first.RestartFingerprint == second.RestartFingerprint {
		t.Fatal("listener certificate replacement was not restart-only", err)
	}
	redirect := filepath.Join(root, "redirect.keytab")
	if err := os.Symlink(key, redirect); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte(strings.Replace(body, key, redirect, 1)), 0600)
	if _, err := source(context.Background()); err == nil {
		t.Fatal("redirected machine input accepted")
	}
}
