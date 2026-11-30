package releasepkg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxExampleCredentialPlaceholdersAndSchema(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "linux-proxy.yaml.example"))
	if err != nil {
		t.Fatal(err)
	}
	if err := safeLinuxExample(nil, body); err != nil {
		t.Fatal("public deployment example refused", err)
	}
	if safeExample(body) == nil {
		t.Fatal("Linux placeholder exception weakened Windows example policy")
	}
	for _, change := range []string{
		strings.ReplaceAll(string(body), "/var/lib/adbind-credentials/machine.keytab", "/etc/krb5.keytab"),
		string(body) + "\npassword: secret\n",
		string(body) + "\nunknown: true\n",
		strings.ReplaceAll(string(body), "tls_revocation: none", "tls_ca_file: /actual/ca.pem"),
		strings.ReplaceAll(string(body), "use_tls: true", "use_tls: false"),
		string(body) + "\nlocal: '-----BEGIN PRIVATE KEY-----'\n",
	} {
		if err := safeLinuxExample(nil, []byte(change)); err == nil {
			t.Fatal("sensitive or invalid Linux example accepted")
		}
	}
}

func TestLinuxOperatorAllowlistAndLicense(t *testing.T) {
	dir := t.TempDir()
	source := openReleaseFixtureRoot(t, filepath.Join("..", ".."))
	root := openReleaseFixtureRoot(t, dir)
	if err := root.Mkdir("deploy", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range linuxDocuments() {
		body, err := source.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.WriteFile("local.keytab", []byte("private fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := linuxOperatorFiles(nil, root)
	if err != nil || len(files) != len(linuxDocuments())+1 || files["local.keytab"] != nil || files["REFACTORING.md"] == nil {
		t.Fatal("Linux operator allowlist failed", err)
	}
	if writeLicenseErr := root.WriteFile("LICENSE", []byte("public license fixture"), 0o600); writeLicenseErr != nil {
		t.Fatal(writeLicenseErr)
	}
	files, err = linuxOperatorFiles(nil, root)
	if err != nil || files["LICENSE"] == nil {
		t.Fatal("optional license omitted", err)
	}
	if err := root.Remove("deploy/adbind-shared.service"); err != nil {
		t.Fatal(err)
	}
	if _, err := linuxOperatorFiles(nil, root); err == nil {
		t.Fatal("missing hardened unit accepted")
	}
}
