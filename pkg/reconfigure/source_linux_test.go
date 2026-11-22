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

func TestLinuxAutomountFileSourceRotationAndRestartPolicy(t *testing.T) {
	path, key, body := linuxSourceFixture(t)
	policy := "automount_sync: {enabled: true, base_dn: 'OU=Linux,DC=example,DC=test', allowed_mount_roots: [/home]}\n"
	if err := os.WriteFile(path, []byte(body+policy), 0o600); err != nil {
		t.Fatal(err)
	}
	source := LinuxFileSource(path, nil, nil)
	first, err := source(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	writeWindowsTestKeytab(t, key, "MACHINE$", "automount-rotated")
	second, err := source(t.Context())
	if err != nil || first.Fingerprint == second.Fingerprint || first.RestartFingerprint != second.RestartFingerprint {
		t.Fatal("same-account keytab rotation lost generation tracking", err)
	}
	if validationErr := first.Config.ValidateReload(second.Config); validationErr != nil {
		t.Fatal("unchanged automount policy blocked protected credential rotation", validationErr)
	}
	if writeErr := os.WriteFile(path, []byte(body+strings.Replace(policy, "OU=Linux,", "OU=Other,", 1)), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	replacement, err := source(t.Context())
	if err != nil || second.Fingerprint == replacement.Fingerprint {
		t.Fatal("automount policy change missing from configuration fingerprint", err)
	}
	if err := second.Config.ValidateReload(replacement.Config); err == nil || !strings.Contains(err.Error(), "restart required for automount_sync") {
		t.Fatal("OU switch escaped restart boundary", err)
	}
}

func linuxSourceFixture(t *testing.T) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path, key := filepath.Join(root, "config.yaml"), filepath.Join(root, "machine.keytab")
	writeWindowsTestKeytab(t, key, "MACHINE$", "synthetic-first")
	body := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: true}\n"+
		"kerberos: {keytab: '%s', principal: 'MACHINE$@EXAMPLE.TEST'}\n", key)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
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
	if validationErr := first.Config.ValidateReload(second.Config); validationErr != nil {
		t.Fatal(validationErr)
	}
	writeWindowsTestKeytab(t, key, "OTHER$", "synthetic-third")
	if _, sourceErr := source(t.Context()); sourceErr == nil {
		t.Fatal("keytab lacking the approved principal accepted")
	}
	writeWindowsTestKeytab(t, key, "MACHINE$", "synthetic-first")
	for _, mode := range []os.FileMode{0o640, 0o644, 0o660} {
		if chmodErr := os.Chmod(key, mode); chmodErr != nil {
			t.Fatal(chmodErr)
		}
		if _, sourceErr := source(t.Context()); sourceErr == nil {
			t.Fatal("excessive keytab permissions accepted", mode)
		}
	}
	if chmodErr := os.Chmod(key, 0o600); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	if writeErr := os.WriteFile(path, []byte(strings.Replace(body, "MACHINE$@EXAMPLE.TEST", "OTHER$@EXAMPLE.TEST", 1)), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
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
	if writeErr := os.WriteFile(certificate, []byte("synthetic-public-certificate-1"), 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
	if writeErr := os.WriteFile(private, []byte("synthetic-private-key-1"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	body += fmt.Sprintf("listeners: {ldap: {enabled: true, tls_certificate: '%s', tls_private_key: '%s'}}\n", certificate, private)
	if writeErr := os.WriteFile(path, []byte(body), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	source := LinuxFileSource(path, nil, nil)
	first, err := source(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(certificate, []byte("synthetic-public-certificate-2"), 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
	second, err := source(t.Context())
	if err != nil || first.RestartFingerprint == second.RestartFingerprint {
		t.Fatal("listener certificate replacement was not restart-only", err)
	}
	redirect := filepath.Join(root, "redirect.keytab")
	if err := os.Symlink(key, redirect); err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(path, []byte(strings.Replace(body, key, redirect, 1)), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, err := source(context.Background()); err == nil {
		t.Fatal("redirected machine input accepted")
	}
}
