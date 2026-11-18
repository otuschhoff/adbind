package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestAutomountDisabledPolicyDefaultsAndValidation(t *testing.T) {
	for _, raw := range []*AutomountSyncConfig{nil, {}, {Enabled: false}} {
		settings, err := (&Config{AutomountSync: raw}).EffectiveAutomountSync()
		if err != nil || settings.Enabled || settings.BaseDN != "" || settings.Schema != "rfc2307bis" ||
			settings.MasterMap != "auto.master" || settings.RefreshInterval != 5*time.Minute ||
			settings.IdleTimeout != 5*time.Minute || settings.MountTimeout != 90*time.Second ||
			len(settings.AllowedMountRoots) != 0 || !reflect.DeepEqual(settings.AllowedFSTypes, []string{"nfs", "nfs4", "cifs"}) ||
			settings.Requirements != (AutomountRequirements{true, true, "/etc/systemd/system", "/var/lib/adbind/automount-sync"}) {
			t.Fatalf("wrong disabled defaults: %+v, %v", settings, err)
		}
	}
	for name, policy := range map[string]AutomountSyncConfig{
		"schema":            {Schema: "auto"},
		"schema-case":       {Schema: "NIS"},
		"master-blank":      {MasterMap: " "},
		"master-limit":      {MasterMap: strings.Repeat("a", 256)},
		"master-nul":        {MasterMap: "auto\x00.master"},
		"master-utf8":       {MasterMap: "\xff"},
		"dn":                {BaseDN: "OU=broken,DC"},
		"dn-root":           {BaseDN: "DC=example,DC=test"},
		"dn-empty-ou":       {BaseDN: "OU=,DC=example,DC=test"},
		"dn-nul":            {BaseDN: `OU=Bad\00,DC=example,DC=test`},
		"dn-newline":        {BaseDN: "OU=Bad\n,DC=example,DC=test"},
		"dn-limit":          {BaseDN: "OU=" + strings.Repeat("a", 4096)},
		"dn-type":           {BaseDN: "OU=Linux,invalid!=Parent,DC=example,DC=test"},
		"dn-oid-single":     {BaseDN: "OU=Linux,2=Parent,DC=example,DC=test"},
		"dn-oid-leading":    {BaseDN: "OU=Linux,2.05=Parent,DC=example,DC=test"},
		"dn-oid-empty":      {BaseDN: "OU=Linux,2..5=Parent,DC=example,DC=test"},
		"dn-oid-letter":     {BaseDN: "OU=Linux,2.x=Parent,DC=example,DC=test"},
		"dn-oid-trailing":   {BaseDN: "OU=Linux,2.=Parent,DC=example,DC=test"},
		"refresh-zero":      {RefreshInterval: pointer(AutomountDuration(0))},
		"idle-small":        {IdleTimeout: pointer(AutomountDuration(time.Millisecond))},
		"idle-negative":     {IdleTimeout: pointer(AutomountDuration(-time.Second))},
		"mount-zero":        {MountTimeout: pointer(AutomountDuration(0))},
		"roots-empty":       {AllowedMountRoots: []string{}},
		"roots-relative":    {AllowedMountRoots: []string{"home"}},
		"roots-root":        {AllowedMountRoots: []string{"/"}},
		"roots-dot":         {AllowedMountRoots: []string{"/srv/../home"}},
		"roots-slashes":     {AllowedMountRoots: []string{"/srv//team"}},
		"roots-trailing":    {AllowedMountRoots: []string{"/home/"}},
		"roots-duplicate":   {AllowedMountRoots: []string{"/home", "/home"}},
		"roots-nul":         {AllowedMountRoots: []string{"/home\x00"}},
		"roots-utf8":        {AllowedMountRoots: []string{"/\xff"}},
		"roots-limit":       {AllowedMountRoots: []string{"/" + strings.Repeat("a", 4096)}},
		"roots-count":       {AllowedMountRoots: make([]string, 65)},
		"fstypes-empty":     {AllowedFSTypes: []string{}},
		"fstypes-duplicate": {AllowedFSTypes: []string{"nfs", "nfs"}},
		"fstypes-helper":    {AllowedFSTypes: []string{"fuse.sshfs"}},
		"fstypes-case":      {AllowedFSTypes: []string{"NFS"}},
		"fstypes-limit":     {AllowedFSTypes: make([]string, 9)},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &Config{AutomountSync: &policy}
			for _, validate := range []func() error{
				func() error { _, err := cfg.EffectiveAutomountSync(); return err },
				cfg.ValidatePlan,
			} {
				if err := validate(); err == nil || !strings.Contains(err.Error(), "automount_sync") {
					t.Fatal("invalid disabled programmatic policy accepted", err)
				}
			}
		})
	}
	if _, err := (*Config)(nil).EffectiveAutomountSync(); err == nil {
		t.Fatal("nil configuration accepted")
	}
	if (*Config)(nil).AutomountSyncEnabled() {
		t.Fatal("nil configuration enabled sync")
	}
}

func TestEffectiveAutomountSyncErrorOrder(t *testing.T) {
	for _, tt := range []struct {
		name        string
		policy      AutomountSyncConfig
		windows     bool
		expectedErr string
	}{
		{
			name:        "host gate precedes schema",
			policy:      AutomountSyncConfig{Enabled: true, Schema: "invalid"},
			windows:     true,
			expectedErr: "automount_sync.enabled requires Linux and runtime.profile: linux_winbind",
		},
		{
			name:        "schema precedes master map",
			policy:      AutomountSyncConfig{Schema: "invalid", MasterMap: " "},
			expectedErr: "automount_sync.schema must be rfc2307bis, nis or sun",
		},
		{
			name:        "master map precedes dn",
			policy:      AutomountSyncConfig{MasterMap: " ", BaseDN: "broken"},
			expectedErr: "automount_sync.master_map must be a nonempty map name of at most 255 bytes without control characters",
		},
		{
			name:        "invalid parent rdn precedes leaf ou requirement",
			policy:      AutomountSyncConfig{BaseDN: "CN=leaf,OU=Parent,invalid!=ancestor"},
			expectedErr: "automount_sync.base_dn contains an invalid RDN",
		},
		{
			name:        "ancestor ou does not satisfy leaf requirement",
			policy:      AutomountSyncConfig{BaseDN: "CN=leaf,OU=Parent", RefreshInterval: pointer(AutomountDuration(0))},
			expectedErr: "automount_sync.base_dn must identify an OU",
		},
		{
			name: "refresh precedes idle",
			policy: AutomountSyncConfig{
				RefreshInterval: pointer(AutomountDuration(0)), IdleTimeout: pointer(AutomountDuration(-time.Second)),
			},
			expectedErr: "automount_sync.refresh_interval must be between 30s and 24h",
		},
		{
			name: "idle precedes mount timeout",
			policy: AutomountSyncConfig{
				IdleTimeout: pointer(AutomountDuration(-time.Second)), MountTimeout: pointer(AutomountDuration(0)),
			},
			expectedErr: "automount_sync.idle_timeout must be zero or between 1s and 24h",
		},
		{
			name:        "mount timeout precedes roots",
			policy:      AutomountSyncConfig{MountTimeout: pointer(AutomountDuration(0)), AllowedMountRoots: []string{}},
			expectedErr: "automount_sync.mount_timeout must be between 1s and 1h",
		},
		{
			name:        "invalid roots precede filesystem allowlist",
			policy:      AutomountSyncConfig{AllowedMountRoots: []string{"/"}, AllowedFSTypes: []string{}},
			expectedErr: "automount_sync.allowed_mount_roots must contain unique canonical absolute paths other than /",
		},
		{
			name:        "supplied empty roots precede filesystem allowlist",
			policy:      AutomountSyncConfig{AllowedMountRoots: []string{}, AllowedFSTypes: []string{"invalid"}},
			expectedErr: "automount_sync.allowed_mount_roots requires 1-64 paths when supplied or enabled",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{AutomountSync: &tt.policy}
			if tt.windows {
				cfg.Runtime.Profile = WindowsProxyProfile
			}
			got, err := cfg.EffectiveAutomountSync()
			if err == nil || err.Error() != tt.expectedErr {
				t.Fatalf("EffectiveAutomountSync() error = %v, want %q", err, tt.expectedErr)
			}
			if !reflect.DeepEqual(got, EffectiveAutomountSync{}) {
				t.Fatalf("EffectiveAutomountSync() returned partial policy: %+v", got)
			}
		})
	}
}

func TestEffectiveAutomountSyncLeafOUAndSliceOwnership(t *testing.T) {
	for _, base := range []string{"CN=leaf+oU=Maps,DC=example", "CN=leaf+2.5.4.11=Maps,DC=example"} {
		t.Run(base, func(t *testing.T) {
			cfg := &Config{AutomountSync: &AutomountSyncConfig{
				BaseDN: base, IdleTimeout: pointer(AutomountDuration(0)),
				AllowedMountRoots: []string{"/zzz", "/aaa"},
				AllowedFSTypes:    []string{"xfs", "nfs"},
			}}
			got, err := cfg.EffectiveAutomountSync()
			if err != nil {
				t.Fatal(err)
			}
			if got.BaseDN != base || got.IdleTimeout != 0 ||
				!reflect.DeepEqual(got.AllowedMountRoots, []string{"/zzz", "/aaa"}) ||
				!reflect.DeepEqual(got.AllowedFSTypes, []string{"xfs", "nfs"}) {
				t.Fatalf("returned policy lost input spelling, ordering or explicit zero: %+v", got)
			}
			got.AllowedMountRoots[0], got.AllowedFSTypes[0] = "/mutated", "none"
			if cfg.AutomountSync.AllowedMountRoots[0] != "/zzz" || cfg.AutomountSync.AllowedFSTypes[0] != "xfs" {
				t.Fatal("returned policy aliases the input slices")
			}
		})
	}
}

func TestAutomountDurationYAMLRoundTrip(t *testing.T) {
	for _, test := range []struct {
		input string
		want  time.Duration
	}{
		{"0", 0},
		{"'0'", 0},
		{"0s", 0},
		{"1s", time.Second},
		{"5m", 5 * time.Minute},
		{"24h", 24 * time.Hour},
		{"1.5s", 1500 * time.Millisecond},
	} {
		var duration AutomountDuration
		if err := yaml.Unmarshal([]byte(test.input), &duration); err != nil || time.Duration(duration) != test.want {
			t.Fatal("valid duration rejected", test, duration, err)
		}
		encoded, err := yaml.Marshal(duration)
		if err != nil {
			t.Fatal(err)
		}
		var restored AutomountDuration
		if err := yaml.Unmarshal(encoded, &restored); err != nil || restored != duration {
			t.Fatal("duration changed during round trip", string(encoded), err)
		}
	}
	for _, input := range []string{"5", "300000000000", "0.0", "true", "[]", "{}", "1fortnight", "999999999999999999999h"} {
		var duration AutomountDuration
		if err := yaml.Unmarshal([]byte(input), &duration); err == nil {
			t.Fatal("ambiguous/invalid duration accepted", input)
		}
	}
}

func TestAutomountWindowsPolicyAndDefaults(t *testing.T) {
	base := "runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\n"
	original, err := ParseOfflineConfigPlan([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	want, err := original.EffectiveWindowsSettings()
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range []string{"{}", "{enabled: false}", "{enabled: false, schema: sun, idle_timeout: 0}"} {
		cfg, parseErr := ParseOfflineConfigPlan([]byte(base + "automount_sync: " + block + "\n"))
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		got, parseErr := cfg.EffectiveWindowsSettings()
		if parseErr != nil || !reflect.DeepEqual(got, want) || cfg.AutomountSyncEnabled() {
			t.Fatal("disabled automount policy changed Windows behavior", parseErr)
		}
	}
	for _, block := range []string{
		"{enabled: true, base_dn: 'OU=Maps,DC=example,DC=test', allowed_mount_roots: [/home]}",
		"{enabled: true}", "{schema: auto}", "{allowed_mount_roots: []}", "{idle_timeout: -1s}", "{unexpected: true}",
	} {
		if cfg, parseErr := ParseOfflineConfigPlan([]byte(base + "automount_sync: " + block + "\n")); cfg != nil || parseErr == nil {
			t.Fatal("enabled or invalid automount Windows policy accepted", block, parseErr)
		}
	}
	programmatic := snapshotForTest(t, original)
	programmatic.AutomountSync = &AutomountSyncConfig{Enabled: true}
	if _, settingsErr := programmatic.EffectiveWindowsSettings(); settingsErr == nil || !strings.Contains(settingsErr.Error(), "automount_sync.enabled") {
		t.Fatal("programmatic enabled Windows policy accepted", settingsErr)
	}
	encoded, err := json.Marshal(want)
	if err != nil || strings.Contains(string(encoded), "automount") {
		t.Fatal("Linux policy leaked into Windows settings", err)
	}
}
