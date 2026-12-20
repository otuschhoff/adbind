//go:build linux

package adbind

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/ldapcert"
)

func certificateCommand(t *testing.T, path, state string, renew bool, flag string) ([]byte, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.Flags().String("config", path, "")
	cmd.Flags().String("state-directory", state, "")
	cmd.Flags().Bool("print-ldap-certificate", false, "")
	cmd.Flags().Bool("renew-ldap-certificate", false, "")
	cmd.Flags().Bool("check-config", false, "")
	if flag != "" {
		if err := cmd.Flags().Set(flag, "true"); err != nil {
			t.Fatal(err)
		}
	}
	err := manageLinuxLDAPCertificate(nil, cmd, path, state, renew)
	return stdout.Bytes(), stderr.String(), err
}

func TestLinuxOfflineCertificateOwnershipAndExplicitRotation(t *testing.T) {
	cfg, path := runtimeFixture(t, false, true)
	root := openLinuxFixtureRoot(t, filepath.Dir(path))
	state := filepath.Join(filepath.Dir(path), "state")
	if out, _, err := certificateCommand(t, path, state, false, ""); err == nil || len(out) != 0 {
		t.Fatal("export implicitly created an identity", err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("missing-identity export created state", err)
	}
	if out, _, err := certificateCommand(t, path, state, true, "check-config"); err == nil || len(out) != 0 {
		t.Fatal("unrelated CLI option accepted", err)
	}
	// Offline management must neither read the machine secret nor contact a DC.
	if err := os.Remove(cfg.Kerberos.Keytab); err != nil {
		t.Fatal(err)
	}
	first, diagnostics, err := certificateCommand(t, path, state, true, "renew-ldap-certificate")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(first)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 ||
		!strings.Contains(diagnostics, "SHA256=") || strings.Contains(string(first), "PRIVATE") {
		t.Fatal("certificate export included non-public material", diagnostics)
	}
	const target = "state/ldap/ldap-server.pem"
	retained, err := root.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	info, err := root.Stat(target)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("identity is not private", err)
	}
	second, _, err := certificateCommand(t, path, state, false, "print-ldap-certificate")
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("export changed retained identity", err)
	}
	after, err := root.ReadFile(target)
	if err != nil || !bytes.Equal(retained, after) {
		t.Fatal("ordinary export rewrote private identity", err)
	}
	lock, err := lockLinuxInstance(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, renew := range []bool{false, true} {
		out, _, certificateCommandErr := certificateCommand(t, path, state, renew, "")
		if certificateCommandErr == nil || len(out) != 0 || !strings.Contains(certificateCommandErr.Error(), "already owned") {
			t.Fatal("management bypassed running instance ownership", certificateCommandErr)
		}
	}
	if lockCloseErr := lock.Close(); lockCloseErr != nil {
		t.Fatal(lockCloseErr)
	}
	third, _, err := certificateCommand(t, path, state, true, "")
	if err != nil || bytes.Equal(first, third) {
		t.Fatal("explicit renewal did not change public pin", err)
	}
	if matches, err := filepath.Glob(filepath.Join(state, "ldap", ".ldap-renew-*")); err != nil || len(matches) != 0 {
		t.Fatal("renewal left private temporary material", matches, err)
	}
}

func TestLinuxSuppliedCertificateManagementFailsClosed(t *testing.T) {
	_, path := runtimeFixture(t, false, true)
	root := filepath.Dir(path)
	fixture := openLinuxFixtureRoot(t, root)
	material, err := ldapcert.Provision(ldapcert.Options{Directory: filepath.Join(root, "supplied"), Hostname: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(root, "public.pem")
	if writeFileErr := fixture.WriteFile("public.pem", material.PublicPEM, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	body := []byte("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nlisteners:\n" +
		"  ldap:\n    enabled: true\n    tls_certificate: " + publicPath + "\n    tls_private_key: " + material.Path + "\n")
	if writeFileErr := fixture.WriteFile(filepath.Base(path), body, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	state := filepath.Join(root, "state")
	out, _, err := certificateCommand(t, path, state, false, "")
	if err != nil || !bytes.Equal(out, material.PublicPEM) {
		t.Fatal("valid supplied pair could not be exported", err)
	}
	if out, _, renewErr := certificateCommand(t, path, state, true, ""); renewErr == nil || len(out) != 0 {
		t.Fatal("supplied identity was implicitly renewed", renewErr)
	}
	keyName, err := filepath.Rel(root, material.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.Chmod(keyName, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, _, err := certificateCommand(t, path, state, false, ""); err == nil || len(out) != 0 {
		t.Fatal("non-private supplied key accepted", err)
	}
	if err := fixture.Chmod(keyName, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(root, "redirect.pem")
	if err := os.Symlink(publicPath, symlink); err != nil {
		t.Fatal(err)
	}
	body = bytes.ReplaceAll(body, []byte(publicPath), []byte(symlink))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _, err := certificateCommand(t, path, state, false, ""); err == nil || len(out) != 0 {
		t.Fatal("redirected supplied certificate accepted", err)
	}
}

func TestLinuxExpiredIdentityRequiresExplicitRenewal(t *testing.T) {
	_, path := runtimeFixture(t, false, true)
	state := filepath.Join(filepath.Dir(path), "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(state, "ldap")
	expired, err := ldapcert.Provision(ldapcert.Options{Directory: directory, Now: time.Now().Add(-100 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(expired.Path)
	if err != nil {
		t.Fatal(err)
	}
	if out, _, certificateCommandErr := certificateCommand(t, path, state, false, ""); certificateCommandErr == nil || len(out) != 0 {
		t.Fatal("expired identity exported as usable", certificateCommandErr)
	}
	unchanged, err := os.ReadFile(expired.Path)
	if err != nil || !bytes.Equal(old, unchanged) {
		t.Fatal("expired identity was silently replaced", err)
	}
	if out, _, err := certificateCommand(t, path, state, true, ""); err != nil || bytes.Equal(out, expired.PublicPEM) {
		t.Fatal("explicit recovery from expired identity failed", err)
	}
}
