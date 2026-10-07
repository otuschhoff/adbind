package reconfigure

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func writeWindowsTestKeytab(t *testing.T, path, account, password string) {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(account, "EXAMPLE.TEST", password, time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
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
		if err := os.WriteFile(files[index], []byte("synthetic-file-metadata-v1"), 0600); err != nil {
			t.Fatal(err)
		}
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
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	topology := "synthetic-topology-v1"
	source := FileSource(path, nil, func() any { return topology })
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
			if err := os.WriteFile(file, []byte("synthetic-file-metadata-v2"), 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
	changes = append(changes, func() {
		if err := os.WriteFile(path, []byte(body+"ldap_proxy:\n  auth:\n    deadline: 20s\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}, func() { topology = "synthetic-topology-v2" })
	for index, change := range changes {
		change()
		next, err := source(context.Background())
		if err != nil || next.Fingerprint == previous.Fingerprint {
			t.Fatalf("generation input %d ignored: %v", index, err)
		}
		if previous.Config.Kerberos.Principal != account+"@EXAMPLE.TEST" && index < 2 {
			t.Fatal("old snapshot changed during identity replacement")
		}
		previous = next
	}
	if previous.Config.Kerberos.Principal != secondAccount+"@EXAMPLE.TEST" {
		t.Fatal("new keytab identity not selected")
	}
	if err := os.WriteFile(path, []byte(body+"ldap_proxy:\n  auth:\n    deadline: 20s\n# formatting only\n"), 0600); err != nil {
		t.Fatal(err)
	}
	next, err := source(context.Background())
	if err != nil || previous.Fingerprint != next.Fingerprint {
		t.Fatal("formatting changed semantic identity", err)
	}
	if err := os.WriteFile(key, []byte("synthetic-secret-corrupt-bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := source(context.Background()); err == nil || strings.Contains(err.Error(), "synthetic-secret-corrupt-bytes") {
		t.Fatal("corrupt keytab accepted or echoed", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source(cancelled); err != context.Canceled {
		t.Fatal("canceled source read inputs", err)
	}
}

func TestWindowsFileSourceMissingOrInactiveInputs(t *testing.T) {
	root := t.TempDir()
	path, key := filepath.Join(root, "config.yaml"), filepath.Join(root, "fixture.keytab")
	writeWindowsTestKeytab(t, key, "FIXTURE$", "synthetic-fixture-password")
	body := fmt.Sprintf("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos: {keytab: '%s'}\n", key)
	disabled := body + "listeners:\n  ldap: {enabled: false, tls_certificate: missing-cert.pem, tls_private_key: missing-key.pem}\nlogging:\n  syslog: {enabled: false, transport: tls, tls_ca_file: missing-ca.pem}\n"
	if err := os.WriteFile(path, []byte(disabled), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := FileSource(path, nil, nil)(context.Background()); err != nil {
		t.Fatal("inactive TLS inputs unnecessarily read", err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := FileSource(path, nil, nil)(context.Background()); err == nil {
		t.Fatal("missing keytab silently accepted")
	}
	if err := os.WriteFile(path, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := FileSource(path, nil, nil)(context.Background()); err == nil {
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
				if err := kt.AddEntry(account, "EXAMPLE.TEST", "synthetic-fixture-only", time.Unix(1, 0), 1, test.enctype); err != nil {
					t.Fatal(err)
				}
			}
			data, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, data, 0600); err != nil {
				t.Fatal(err)
			}
			principal := ""
			if test.principal != "" {
				principal = fmt.Sprintf("  principal: '%s'\n", test.principal)
			}
			body := fmt.Sprintf("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos:\n  keytab: '%s'\n%s", file, principal)
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if result, err := FileSource(path, nil, nil)(context.Background()); err == nil || !strings.Contains(err.Error(), test.errorText) || result.Config != nil {
				t.Fatal("unsafe keytab yielded a configuration snapshot", err)
			}
		})
	}
}

func TestUnimplementedWindowsProfileCannotPrepareOrReplaceGeneration(t *testing.T) {
	var prepares atomic.Int32
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		prepares.Add(1)
		return Candidate{Handler: &testHandler{}}, nil
	})
	t.Cleanup(func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	source := func(context.Context) (Snapshot, error) {
		return Snapshot{Config: &config.Config{Runtime: config.RuntimeConfig{Profile: config.WindowsProxyProfile}}}, nil
	}
	if err := manager.Reload(context.Background(), source, false); !errors.Is(err, config.ErrRuntimeUnsupported) || prepares.Load() != 0 || manager.Status().Generation != 0 {
		t.Fatal("unfinished runtime prepared initial resources", err)
	}
	var version atomic.Uint32
	version.Store(1)
	if err := manager.Reload(context.Background(), testSource(&version), false); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reload(context.Background(), source, true); !errors.Is(err, config.ErrRuntimeUnsupported) || prepares.Load() != 1 || manager.Status().Generation != 1 {
		t.Fatal("unfinished runtime replaced active generation", err)
	}
}
