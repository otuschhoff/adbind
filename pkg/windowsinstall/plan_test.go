package windowsinstall

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func planFixture(t *testing.T, extra string) (Options, windowsplatform.Paths, []byte) {
	t.Helper()
	root := t.TempDir()
	cfg := filepath.Join(root, "source.yaml")
	if err := os.WriteFile(cfg, []byte("runtime:\n  profile: windows_proxy\ndomain:\n  dns_domain: example.test\n"+extra), 0o600); err != nil {
		t.Fatal(err)
	}
	image := make([]byte, 256)
	copy(image, "MZ")
	binary.LittleEndian.PutUint32(image[60:], 128)
	copy(image[128:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(image[132:], 0x8664)
	binary.LittleEndian.PutUint16(image[134:], 1)
	binary.LittleEndian.PutUint16(image[150:], 2)
	copy(image[152:], ".rsrc")
	binary.LittleEndian.PutUint32(image[168:], 1)
	binary.LittleEndian.PutUint32(image[172:], 240)
	exe := filepath.Join(root, "source.exe")
	if err := os.WriteFile(exe, image, 0o600); err != nil {
		t.Fatal(err)
	}
	kt := keytab.New()
	if err := kt.AddEntry("HOST$", "EXAMPLE.TEST", []byte("synthetic-fixture-not-a-real-password"), time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clear(body)
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
	})
	data := filepath.Join(root, "managed")
	paths := windowsplatform.Paths{
		InstallDir: filepath.Join(root, "programs"), DataDir: data,
		Config: filepath.Join(data, "config.yaml"), StateDir: filepath.Join(data, "state"),
		Keytab: filepath.Join(data, "secrets", "adbind.keytab"), LogFile: filepath.Join(data, "logs", "adbind.jsonl"),
	}
	return Options{Name: "adbind-fixture", Config: cfg, Binary: exe, Keytab: filepath.Join(root, "source.keytab")}, paths, body
}

func TestPlanIsImmutableBoundedAndSecretFree(t *testing.T) {
	opts, paths, body := planFixture(t, "")
	before := bytes.Clone(body)
	defer clear(before)
	p, err := Prepare(nil, opts, paths, "HOST", func(string, int64) ([]byte, error) { return bytes.Clone(body), nil })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !bytes.Equal(before, body) || p.Principal.Principal != "HOST$@EXAMPLE.TEST" ||
		p.Settings.KeytabPath != paths.Keytab || len(p.files) != 2 {
		t.Fatal("plan modified source bytes or did not pin managed identity")
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, body) || bytes.Contains(data, []byte(opts.Keytab)) || bytes.Contains(data, []byte("synthetic-fixture")) {
		t.Fatal("plan JSON exposed source or credential material")
	}
	file, err := p.configInput()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(file.body)
	path := filepath.Join(t.TempDir(), "managed.yaml")
	if writeFileErr := os.WriteFile(path, file.body, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	cfg, err := config.LoadConfigPlan(nil, path)
	if err != nil || cfg.Kerberos.Keytab != paths.Keytab || cfg.Kerberos.Principal != "HOST$@EXAMPLE.TEST" ||
		cfg.Kerberos.CredentialBackend != "keytab" {
		t.Fatalf("managed config does not round-trip: %v", err)
	}
	input := p.files[0].body
	p.Close()
	if !bytes.Equal(input, make([]byte, len(input))) {
		t.Fatal("plan Close did not erase credentials")
	}
}

func TestPlanRiskAndIdentityFailuresAreExplicit(t *testing.T) {
	for _, test := range []struct{ extra, principal, want string }{
		{"ldap_proxy:\n  auth:\n    mode: race\n", "", "acknowledge-auth-race-risk"},
		{"ldap_proxy:\n  auth:\n    password_cache:\n      enabled: true\n", "", "acknowledge-password-cache-risk"},
		{"", "ABSENT$@EXAMPLE.TEST", "absent"},
		{"ldap:\n  bind_dn: user\n  bind_password: synthetic\n", "", "not LDAP bind"},
	} {
		t.Run(test.want, func(t *testing.T) {
			opts, paths, body := planFixture(t, test.extra)
			opts.Principal = test.principal
			p, err := Prepare(nil, opts, paths, "HOST", func(string, int64) ([]byte, error) { return bytes.Clone(body), nil })
			if p != nil {
				p.Close()
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("wrong error: %v", err)
			}
		})
	}
}

func TestFirewallIsExplicitAndNarrowlyScoped(t *testing.T) {
	p := &Plan{
		Name: "adbind-fixture", Paths: windowsplatform.Paths{InstallDir: "/managed/programs"},
		Settings: config.WindowsSettings{
			DNS:      config.EffectiveListener{Enabled: true, Address: "127.0.0.1", Port: 53, Transports: []string{"tcp", "udp"}},
			Kerberos: config.EffectiveListener{Address: "127.0.0.1"},
			LDAP: config.EffectiveListener{
				Enabled: true, Address: "192.0.2.10", Port: 1389,
				Transports: []string{"tcp"}, AllowedClients: []string{"192.0.2.0/24"},
			},
		},
	}
	rules, err := firewallPlan(p)
	if err != nil || len(rules) != 1 {
		t.Fatalf("wrong firewall plan: %v %v", rules, err)
	}
	for name, rule := range rules {
		if name != rule.Name || rule.ApplicationName != filepath.Join(p.Paths.InstallDir, "adbind.exe") ||
			rule.ServiceName != p.Name || rule.LocalAddresses != "192.0.2.10" || rule.RemoteAddresses != "192.0.2.0/24" ||
			rule.LocalPorts != "1389" || rule.Protocol != 6 || rule.Direction != 1 || rule.Description != owner {
			t.Fatal("unscoped firewall rule", rule)
		}
	}
	p.Settings.LDAP.AllowedClients = nil
	if _, err := firewallPlan(p); err == nil {
		t.Fatal("accepted unrestricted clients")
	}
	p.Settings.LDAP.AllowedClients = []string{"0.0.0.0/0"}
	if _, err := firewallPlan(p); err == nil {
		t.Fatal("accepted all clients")
	}
}
