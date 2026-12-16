package reconfigure

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func writeWindowsTestKeytab(t *testing.T, path, account, password string) {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(account, "EXAMPLE.TEST", []byte(password), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsFileSourceTracksResolvedIdentityPolicyAndTLSInputs(t *testing.T) {
	root := t.TempDir()
	path, key := filepath.Join(root, "config.yaml"), filepath.Join(root, "fixture.keytab")
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	account := "RENAMED$"
	if strings.EqualFold(strings.Split(hostname, ".")[0]+"$", account) {
		account = "ALTERNATE$"
	}
	files := make([]string, 5)
	for index, name := range []string{"ldap-ca.pem", "server.pem", "server-key.pem", "syslog-cert.pem", "syslog-key.pem"} {
		files[index] = filepath.Join(root, name)
		if writeErr := os.WriteFile(files[index], []byte("synthetic-file-metadata-v1"), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if caWriteErr := os.WriteFile(files[0], testcert.NewAuthority(t, nil).PEM(), 0o600); caWriteErr != nil {
		t.Fatal(caWriteErr)
	}
	writeWindowsTestKeytab(t, key, account, "synthetic-password-v1")
	body := fmt.Sprintf(`runtime:
  profile: windows_proxy
domain:
  dns_domain: example.test
kerberos:
  keytab: '%s'
ldap:
  tls_ca_file: '%s'
listeners:
  ldap:
    tls_certificate: '%s'
    tls_private_key: '%s'
logging:
  syslog:
    enabled: true
    transport: tls
    tls_ca_file: '%s'
    tls_certificate: '%s'
    tls_private_key: '%s'
`, key, files[0], files[1], files[2], files[0], files[3], files[4])
	if configWriteErr := os.WriteFile(path, []byte(body), 0o600); configWriteErr != nil {
		t.Fatal(configWriteErr)
	}
	topology := "synthetic-topology-v1"
	source := FileSource(nil, path, nil, func() any { return topology })
	previous, err := source(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := previous.Config.EffectiveWindowsSettings()
	if err != nil || settings.Identity.Principal != account+"@EXAMPLE.TEST" || settings.Identity.Source != "keytab_machine" || !settings.Identity.HostnameMismatch {
		t.Fatal("unresolved/incorrect Windows identity", settings.Identity, err)
	}
	secondAccount := "OTHER$"
	if strings.EqualFold(strings.Split(hostname, ".")[0]+"$", secondAccount) {
		secondAccount = "REPLACED$"
	}
	changes := []func(){
		func() { writeWindowsTestKeytab(t, key, account, "synthetic-password-v2") },
		func() { writeWindowsTestKeytab(t, key, secondAccount, "synthetic-password-v3") },
	}
	for _, file := range files {
		changes = append(changes, func() {
			body := []byte("synthetic-file-metadata-v2")
			if file == files[0] {
				body = testcert.NewAuthority(t, nil).PEM()
			}
			if writeFileErr := os.WriteFile(file, body, 0o600); writeFileErr != nil {
				t.Fatal(writeFileErr)
			}
		})
	}
	changes = append(changes, func() {
		if writeDeadlineErr := os.WriteFile(path, []byte(body+"ldap_proxy:\n  auth:\n    deadline: 20s\n"), 0o600); writeDeadlineErr != nil {
			t.Fatal(writeDeadlineErr)
		}
	}, func() { topology = "synthetic-topology-v2" })
	for index, change := range changes {
		change()
		next, sourceErr := source(context.Background())
		if sourceErr != nil || next.Fingerprint == previous.Fingerprint {
			t.Fatalf("generation input %d ignored: %v", index, sourceErr)
		}
		restartChanged := next.RestartFingerprint != previous.RestartFingerprint
		if restartChanged != (index >= 2 && index < 2+len(files)) {
			t.Fatalf("generation input %d had wrong restart-only classification", index)
		}
		if previous.Config.Kerberos.Principal != account+"@EXAMPLE.TEST" && index < 2 {
			t.Fatal("old snapshot changed during identity replacement")
		}
		previous = next
	}
	if previous.Config.Kerberos.Principal != secondAccount+"@EXAMPLE.TEST" {
		t.Fatal("new keytab identity not selected")
	}
	if writeFormattingErr := os.WriteFile(path, []byte(body+"ldap_proxy:\n  auth:\n    deadline: 20s\n# formatting only\n"), 0o600); writeFormattingErr != nil {
		t.Fatal(writeFormattingErr)
	}
	next, err := source(context.Background())
	if err != nil || previous.Fingerprint != next.Fingerprint {
		t.Fatal("formatting changed semantic identity", err)
	}
	if err := os.WriteFile(key, []byte("synthetic-secret-corrupt-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := source(context.Background()); err == nil || strings.Contains(err.Error(), "synthetic-secret-corrupt-bytes") {
		t.Fatal("corrupt keytab accepted or echoed", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled source read inputs", err)
	}
}

func TestWindowsFileSourceMissingOrInactiveInputs(t *testing.T) {
	root := t.TempDir()
	path, key := filepath.Join(root, "config.yaml"), filepath.Join(root, "fixture.keytab")
	writeWindowsTestKeytab(t, key, "FIXTURE$", "synthetic-fixture-password")
	body := fmt.Sprintf("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos: {keytab: '%s'}\n", key)
	disabled := body + "listeners:\n  ldap: {enabled: false, tls_certificate: missing-cert.pem, tls_private_key: missing-key.pem}\nlogging:\n  syslog: {enabled: false, transport: tls, tls_ca_file: missing-ca.pem}\n"
	if err := os.WriteFile(path, []byte(disabled), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FileSource(nil, path, nil, nil)(context.Background()); err != nil {
		t.Fatal("inactive TLS inputs unnecessarily read", err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := FileSource(nil, path, nil, nil)(context.Background()); err == nil {
		t.Fatal("missing keytab silently accepted")
	}
	if err := os.WriteFile(path, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FileSource(nil, path, nil, nil)(context.Background()); err == nil {
		t.Fatal("unprovisioned keytab silently accepted")
	}
}

func TestWindowsFileSourceRejectsUnsafeKeytabIdentity(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	alternate := "W01ALTERNATE$"
	if strings.EqualFold(strings.Split(hostname, ".")[0]+"$", alternate) {
		alternate = "W01OTHER$"
	}
	other := "W01SECOND$"
	if strings.EqualFold(strings.Split(hostname, ".")[0]+"$", other) {
		other = "W01THIRD$"
	}
	tests := []struct {
		name, principal, errorText string
		accounts                   []string
		enctype                    int32
	}{
		{"ambiguous", "", "ambiguous", []string{alternate, other}, 18},
		{"unusable", "", "no usable AES", []string{alternate}, 23},
		{"implicit SPN", "", "no machine-account", []string{"host/fixture.example.test"}, 18},
		{"missing explicit", "MISSING$@EXAMPLE.TEST", "absent", []string{alternate}, 18},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			path, file := filepath.Join(root, "config.yaml"), filepath.Join(root, "fixture.keytab")
			kt := keytab.New()
			for _, account := range test.accounts {
				if err := kt.AddEntry(account, "EXAMPLE.TEST", []byte("synthetic-fixture-only"), time.Unix(1, 0), 1, test.enctype); err != nil {
					t.Fatal(err)
				}
			}
			data, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, data, 0o600); err != nil {
				t.Fatal(err)
			}
			principal := ""
			if test.principal != "" {
				principal = fmt.Sprintf("  principal: '%s'\n", test.principal)
			}
			body := fmt.Sprintf("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos:\n  keytab: '%s'\n%s", file, principal)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if result, err := FileSource(nil, path, nil, nil)(context.Background()); err == nil || !strings.Contains(err.Error(), test.errorText) || result.Config != nil {
				t.Fatal("unsafe keytab yielded a configuration snapshot", err)
			}
		})
	}
}
