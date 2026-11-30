//go:build linux

package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const automountPolicyYAML = "automount_sync:\n  enabled: true\n  base_dn: OU=Linux,OU=Automount,DC=example,DC=test\n  allowed_mount_roots: [/home, /srv, /mnt]\n"

func TestAutomountLegacyRuntimeMergeCompatibility(t *testing.T) {
	body := "domain: {dns_domain: example.test}\nldap: {bind_dn: fixture, bind_password: fixture}\n" +
		"runtime: {<<: {profile: linux_winbind}}\n"
	for _, block := range []string{"", "automount_sync: {enabled: false}\n"} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(body+block))
		if err != nil || cfg.HasLinuxRuntimeOptions() {
			t.Fatal("automount YAML validation changed existing legacy merge behavior", err)
		}
	}
}

func TestAutomountPolicyExactResourceBounds(t *testing.T) {
	roots := make([]string, 64)
	for index := range roots {
		roots[index] = fmt.Sprintf("/mount-%d", index)
	}
	roots[0] = "/" + strings.Repeat("a", 4095)
	cfg := &Config{AutomountSync: &AutomountSyncConfig{
		Enabled: true, BaseDN: "OU=" + strings.Repeat("a", 4093),
		MasterMap: strings.Repeat("a", 255), AllowedMountRoots: roots,
	}}
	if _, err := cfg.EffectiveAutomountSync(); err != nil {
		t.Fatal("exact supported policy bounds rejected", err)
	}
	for name, mutate := range map[string]func(*Config){
		"roots-count": func(c *Config) {
			c.AutomountSync.AllowedMountRoots = append(c.AutomountSync.AllowedMountRoots, "/one-too-many")
		},
		"root-bytes": func(c *Config) { c.AutomountSync.AllowedMountRoots[0] += "a" },
		"dn-bytes":   func(c *Config) { c.AutomountSync.BaseDN += "a" },
		"map-bytes":  func(c *Config) { c.AutomountSync.MasterMap += "a" },
	} {
		t.Run(name, func(t *testing.T) {
			next := snapshotForTest(t, cfg)
			mutate(next)
			if _, err := next.EffectiveAutomountSync(); err == nil {
				t.Fatal("policy bound plus one accepted")
			}
		})
	}
}

func automountPlan(t *testing.T, fields string) *Config {
	t.Helper()
	cfg, err := ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\n"+automountPolicyYAML+fields))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestAutomountEnabledDefaultsAndRuntimeGate(t *testing.T) {
	cfg := automountPlan(t, "")
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		t.Fatal(err)
	}
	policy := settings.AutomountSync
	if policy == nil || !policy.Enabled || policy.BaseDN != "OU=Linux,OU=Automount,DC=example,DC=test" ||
		policy.Schema != "rfc2307bis" || policy.MasterMap != "auto.master" ||
		policy.RefreshInterval != 5*time.Minute || policy.IdleTimeout != 5*time.Minute || policy.MountTimeout != 90*time.Second ||
		!reflect.DeepEqual(policy.AllowedMountRoots, []string{"/home", "/srv", "/mnt"}) ||
		!reflect.DeepEqual(policy.AllowedFSTypes, []string{"nfs", "nfs4", "cifs"}) ||
		!cfg.HasLinuxRuntimeOptions() || !cfg.AutomountSyncEnabled() || !cfg.WinbindEnabled() || cfg.LinuxLDAPProxyEnabled() {
		t.Fatalf("incomplete policy/default runtime selection: %+v, %+v", cfg, policy)
	}
	if err := cfg.ValidatePlan(); err != nil {
		t.Fatal("valid enabled policy required runtime inputs", err)
	}
	if err := cfg.RequireSupportedRuntime(); err != nil {
		t.Fatal("shared Linux runtime unavailable", err)
	}
	if err := cfg.RequireLegacyRuntime(); err == nil || !strings.Contains(err.Error(), "shared Linux runtime") {
		t.Fatal("legacy runtime accepted automount sync", err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("domain: {dns_domain: example.test}\nkerberos: {keytab: '"+filepath.Join(filepath.Dir(path), "absent.keytab")+"'}\n"+automountPolicyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfigPlan(nil, path); cfg == nil || err != nil {
		t.Fatal("enabled policy unavailable for planning", err)
	}
	if cfg, err := LoadConfig(nil, path); cfg == nil || err != nil {
		t.Fatal("production loader rejected supported policy", err)
	}
}

func TestAutomountLegacySelectionAndEffectiveJSONUnchanged(t *testing.T) {
	base := "domain: {dns_domain: EXAMPLE.TEST.}\nldap: {bind_dn: fixture, bind_password: fixture}\n"
	for _, parse := range []func([]byte) (*Config, error){func(data []byte) (*Config, error) { return ParseConfigPlan(nil, data) }, func(data []byte) (*Config, error) { return ParseOfflineConfigPlan(nil, data) }, func(data []byte) (*Config, error) { return ParseRuntimeConfigPlan(nil, data) }} {
		original, err := parse([]byte(base))
		if err != nil {
			t.Fatal(err)
		}
		want, err := original.EffectiveLinuxSettings()
		if err != nil {
			t.Fatal(err)
		}
		wantJSON, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		for _, block := range []string{
			"", "automount_sync: {}\n", "automount_sync: {enabled: false}\n",
			"automount_sync: {enabled: false, schema: sun, allowed_mount_roots: [/srv], idle_timeout: 0}\n",
		} {
			cfg, err := parse([]byte(base + block))
			if err != nil || cfg.HasLinuxRuntimeOptions() || cfg.AutomountSyncEnabled() {
				t.Fatal("omitted/disabled policy changed runtime selection", block, err)
			}
			if runtimeErr := cfg.RequireLegacyRuntime(); runtimeErr != nil {
				t.Fatal("omitted/disabled policy blocked legacy runtime", runtimeErr)
			}
			got, err := cfg.EffectiveLinuxSettings()
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("disabled policy changed effective Linux settings", block, err)
			}
			gotJSON, err := json.Marshal(got)
			if err != nil || string(gotJSON) != string(wantJSON) || strings.Contains(string(gotJSON), "automount") {
				t.Fatal("disabled policy changed effective JSON", block, err)
			}
			cfg.AutomountSync = nil
			if !reflect.DeepEqual(cfg, original) {
				t.Fatal("disabled policy changed legacy defaults or authentication", block)
			}
		}
	}
}

func TestAutomountIndependentListenerPolicies(t *testing.T) {
	for _, winbind := range []bool{false, true} {
		for _, ldap := range []bool{false, true} {
			for _, proxies := range []bool{false, true} {
				t.Run(fmt.Sprintf("winbind-%t-ldap-%t-dns-krb-%t", winbind, ldap, proxies), func(t *testing.T) {
					cfg := automountPlan(t, fmt.Sprintf("winbind: {enabled: %t}\nlisteners: {ldap: {enabled: %t}, dns: {enabled: %t}, kerberos: {enabled: %t}}\n",
						winbind, ldap, proxies, proxies))
					got, err := cfg.EffectiveLinuxSettings()
					if err != nil || got.AutomountSync == nil || !got.AutomountSync.Enabled || !cfg.HasLinuxRuntimeOptions() ||
						got.WinbindEnabled != winbind || got.Proxy.LDAP.Enabled != ldap || got.Proxy.DNS.Enabled != proxies || got.Proxy.Kerberos.Enabled != proxies {
						t.Fatal("automount policy coupled independent listeners", got, err)
					}
					if !winbind && (cfg.SocketPath != "" || cfg.ProtocolVersion != 0 || cfg.LDAP.HomeDirBase != "") {
						t.Fatal("disabled winbind acquired NSS/socket defaults")
					}
				})
			}
		}
	}
	if _, err := ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\n"+automountPolicyYAML+
		"ldap: {bind_dn: fixture, bind_password: never-echo-this}\n")); err == nil || strings.Contains(err.Error(), "never-echo-this") {
		t.Fatal("machine sync accepted simple-bind credentials or leaked input", err)
	}
}

func TestAutomountYAMLValidationAndBounds(t *testing.T) {
	for name, fields := range map[string]string{
		"refresh-min": "  refresh_interval: 30s\n", "refresh-max": "  refresh_interval: 24h\n",
		"idle-zero": "  idle_timeout: 0\n", "idle-zero-string": "  idle_timeout: '0'\n",
		"idle-zero-duration": "  idle_timeout: 0s\n", "idle-min": "  idle_timeout: 1s\n", "idle-max": "  idle_timeout: 24h\n",
		"mount-min": "  mount_timeout: 1s\n", "mount-max": "  mount_timeout: 1h\n",
		"schema-nis": "  schema: nis\n", "schema-sun": "  schema: sun\n",
		"all-types": "  allowed_fstypes: [nfs, nfs4, cifs, ext4, xfs, btrfs, iso9660, none]\n",
		"master":    "  master_map: auto.host.master\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := automountPlan(t, fields)
			got, err := cfg.EffectiveAutomountSync()
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(name, "idle-zero") && got.IdleTimeout != 0 {
				t.Fatal("explicit zero replaced by default")
			}
		})
	}
	for _, dn := range []string{
		`OU=Linux\,East,OU=Automount,DC=example,DC=test`,
		`OU=Linux\+East+CN=Alias,OU=Automount,DC=example,DC=test`,
		`ou=Linux,dc=example,dc=test`, `2.5.4.11=Linux,DC=example,DC=test`,
		`OU=Linux,2.5.4.0=Parent,DC=example,DC=test`,
	} {
		body := "domain: {dns_domain: example.test}\nautomount_sync: {enabled: true, base_dn: '" + dn + "', allowed_mount_roots: [/home]}\n"
		cfg, err := ParseOfflineConfigPlan(nil, []byte(body))
		if err != nil || cfg.AutomountSync.BaseDN != dn {
			t.Fatal("valid OU DN altered or rejected", dn, err)
		}
	}
	for name, block := range map[string]string{
		"unknown": "{unknown: true}", "duplicate": "{enabled: false, enabled: true}",
		"null-block": "null", "null-field": "{schema: null}", "null-element": "{allowed_mount_roots: [null]}",
		"scalar-block": "false", "sequence-block": "[]", "bool-string": "{enabled: 'false'}",
		"bool-integer": "{enabled: 0}", "schema-integer": "{schema: 2307}", "master-integer": "{master_map: 1}",
		"dn-bool": "{base_dn: false}", "dn-broken": "{base_dn: 'OU=Linux,DC'}",
		"empty-string": "{master_map: ''}", "empty-dn": "{base_dn: ''}", "empty-schema": "{schema: ''}",
		"empty-roots": "{allowed_mount_roots: []}", "empty-fstypes": "{allowed_fstypes: []}",
		"numeric-root": "{allowed_mount_roots: [123]}", "bool-type": "{allowed_fstypes: [false]}",
		"missing-dn":    "{enabled: true, allowed_mount_roots: [/home]}",
		"missing-roots": "{enabled: true, base_dn: 'OU=Linux,DC=example,DC=test'}",
		"wrong-schema":  "{schema: bogus}", "wrong-type": "{allowed_fstypes: [auto]}",
		"duration-unitless": "{refresh_interval: 300}", "duration-float": "{idle_timeout: 0.0}",
		"duration-broken": "{mount_timeout: never-echo-this}", "duration-overflow": "{mount_timeout: 9999999999999999999999h}",
		"refresh-low": "{refresh_interval: 29.999s}", "refresh-high": "{refresh_interval: 24h1ns}",
		"idle-low": "{idle_timeout: 999ms}", "idle-high": "{idle_timeout: 24h1ns}", "idle-negative": "{idle_timeout: -1s}",
		"mount-low": "{mount_timeout: 999ms}", "mount-high": "{mount_timeout: 1h1ns}",
		"alias": "&defaults {enabled: false, schema: &s nis, master_map: *s}",
		"merge": "{<<: {schema: nis}}",
	} {
		t.Run(name, func(t *testing.T) {
			body := []byte("domain: {dns_domain: example.test}\nautomount_sync: " + block + "\n")
			for _, parse := range []func([]byte) (*Config, error){func(data []byte) (*Config, error) { return ParseConfigPlan(nil, data) }, func(data []byte) (*Config, error) { return ParseOfflineConfigPlan(nil, data) }, func(data []byte) (*Config, error) { return ParseRuntimeConfigPlan(nil, data) }} {
				cfg, err := parse(body)
				if cfg != nil || err == nil || strings.Contains(err.Error(), "never-echo-this") {
					t.Fatal("invalid policy accepted or leaked supplied value", block, err)
				}
			}
		})
	}
}

func TestAutomountSnapshotAndEffectiveSettingsIsolation(t *testing.T) {
	cfg := automountPlan(t, "  refresh_interval: 30s\n  idle_timeout: 0\n  mount_timeout: 1s\n  allowed_fstypes: [nfs, ext4]\n")
	before := snapshotForTest(t, cfg)
	snapshot := snapshotForTest(t, cfg)
	snapshot.AutomountSync.Enabled = false
	snapshot.AutomountSync.BaseDN = "OU=Other,DC=example,DC=test"
	snapshot.AutomountSync.Schema = "sun"
	snapshot.AutomountSync.MasterMap = "other"
	*snapshot.AutomountSync.RefreshInterval = AutomountDuration(time.Minute)
	*snapshot.AutomountSync.IdleTimeout = AutomountDuration(time.Minute)
	*snapshot.AutomountSync.MountTimeout = AutomountDuration(time.Minute)
	snapshot.AutomountSync.AllowedMountRoots[0] = "/other"
	snapshot.AutomountSync.AllowedFSTypes[0] = "xfs"
	got, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		t.Fatal(err)
	}
	got.AutomountSync.AllowedMountRoots[0] = "/changed"
	got.AutomountSync.AllowedFSTypes[0] = "xfs"
	direct, err := cfg.EffectiveAutomountSync()
	if err != nil {
		t.Fatal(err)
	}
	direct.AllowedMountRoots[0] = "/changed"
	direct.AllowedFSTypes[0] = "xfs"
	if !reflect.DeepEqual(cfg, before) {
		t.Fatal("snapshot or effective settings alias mutable configuration")
	}
	encoded, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	var restored Config
	if err := json.Unmarshal(encoded, &restored); err != nil || !reflect.DeepEqual(restored.AutomountSync, before.AutomountSync) {
		t.Fatal("JSON configuration snapshot changed policy", err)
	}
}

func TestAutomountEveryPolicyChangeRequiresRestart(t *testing.T) {
	cfg := automountPlan(t, "  refresh_interval: 30s\n  idle_timeout: 0\n  mount_timeout: 1s\n  allowed_fstypes: [nfs]\n")
	for name, mutate := range map[string]func(*Config){
		"enable":  func(c *Config) { c.AutomountSync.Enabled = false },
		"remove":  func(c *Config) { c.AutomountSync = nil },
		"base":    func(c *Config) { c.AutomountSync.BaseDN = "OU=Other,DC=example,DC=test" },
		"schema":  func(c *Config) { c.AutomountSync.Schema = "sun" },
		"master":  func(c *Config) { c.AutomountSync.MasterMap = "auto.other" },
		"refresh": func(c *Config) { *c.AutomountSync.RefreshInterval = AutomountDuration(time.Minute) },
		"idle":    func(c *Config) { *c.AutomountSync.IdleTimeout = AutomountDuration(time.Minute) },
		"mount":   func(c *Config) { *c.AutomountSync.MountTimeout = AutomountDuration(time.Minute) },
		"roots":   func(c *Config) { c.AutomountSync.AllowedMountRoots = []string{"/srv"} },
		"types":   func(c *Config) { c.AutomountSync.AllowedFSTypes = []string{"nfs4"} },
		"default": func(c *Config) { c.AutomountSync.RefreshInterval = nil },
	} {
		t.Run(name, func(t *testing.T) {
			next := snapshotForTest(t, cfg)
			mutate(next)
			for _, pair := range [][2]*Config{{cfg, next}, {next, cfg}} {
				if err := pair[0].ValidateReload(pair[1]); err == nil || !strings.Contains(err.Error(), "restart required for automount_sync") {
					t.Fatal("policy change allowed without restart", err)
				}
			}
		})
	}
	legacy := snapshotForTest(t, cfg)
	legacy.AutomountSync = nil
	disabled := snapshotForTest(t, legacy)
	disabled.AutomountSync = &AutomountSyncConfig{}
	if err := legacy.ValidateReload(disabled); err == nil || !strings.Contains(err.Error(), "restart required for automount_sync") {
		t.Fatal("adding disabled policy escaped restart classification", err)
	}

	keytab := filepath.Join(t.TempDir(), "synthetic.keytab")
	if err := os.WriteFile(keytab, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Kerberos.Keytab = keytab
	next := snapshotForTest(t, cfg)
	next.Kerberos.ServiceSPN = "ldap/other.example.test@EXAMPLE.TEST"
	next.Kerberos.KDCOverride = "dc2.example.test:88"
	next.LDAP.DisableReadHedge = true
	next.LDAP.TLSRevocation = "strict"
	next.LDAP.Server = "ldap://dc2.example.test:389"
	if err := cfg.ValidateReload(next); err != nil {
		t.Fatal("unchanged automount policy blocked supported LDAP/Kerberos reload", err)
	}
	if !reflect.DeepEqual(cfg.AutomountSync, next.AutomountSync) {
		t.Fatal("credential reload altered automount policy")
	}
}
