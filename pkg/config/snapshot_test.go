package config

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestSnapshotOptionalPolicyShape(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  Config
	}{
		{name: "zero"},
		{name: "allocated-empty", cfg: Config{
			Kerberos: &KerberosConfig{}, Winbind: &WinbindConfig{},
			IdentityQueries: &IdentityQueriesConfig{}, Listeners: &ListenersConfig{},
			LDAPProxy: &LDAPProxyConfig{}, Logging: &LoggingConfig{}, AutomountSync: &AutomountSyncConfig{},
		}},
		{name: "explicit-zero", cfg: Config{
			Winbind: &WinbindConfig{Enabled: pointer(false)},
			AutomountSync: &AutomountSyncConfig{
				IdleTimeout: pointer(AutomountDuration(0)), AllowedMountRoots: []string{}, AllowedFSTypes: []string{},
			},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := snapshotForTest(t, &test.cfg)
			if got == &test.cfg || !reflect.DeepEqual(got, &test.cfg) {
				t.Fatal("snapshot changed optional policy shape or reused its receiver")
			}
			if test.cfg.Kerberos != nil && got.Kerberos == test.cfg.Kerberos ||
				test.cfg.Winbind != nil && got.Winbind == test.cfg.Winbind ||
				test.cfg.IdentityQueries != nil && got.IdentityQueries == test.cfg.IdentityQueries ||
				test.cfg.Listeners != nil && got.Listeners == test.cfg.Listeners ||
				test.cfg.LDAPProxy != nil && got.LDAPProxy == test.cfg.LDAPProxy ||
				test.cfg.Logging != nil && got.Logging == test.cfg.Logging ||
				test.cfg.AutomountSync != nil && got.AutomountSync == test.cfg.AutomountSync {
				t.Fatal("snapshot reused an optional policy block")
			}
		})
	}
}

func TestWithLDAPTrustSnapshotOwnership(t *testing.T) {
	for _, test := range []struct {
		name          string
		current, next *ldaptransport.Trust
	}{
		{name: "absent"},
		{name: "install", next: &ldaptransport.Trust{}},
		{name: "remove", current: &ldaptransport.Trust{}},
		{name: "replace", current: &ldaptransport.Trust{}, next: &ldaptransport.Trust{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{
				ldapTrust: test.current, ldapPageSizeDefaulted: true,
				Kerberos: &KerberosConfig{Principal: "original", JoinIdentity: &keytabutil.JoinIdentity{}},
				Winbind:  &WinbindConfig{Enabled: pointer(true)},
				AutomountSync: &AutomountSyncConfig{
					AllowedMountRoots: []string{"/home"}, IdleTimeout: pointer(AutomountDuration(0)),
				},
			}
			got := cfg.WithLDAPTrust(test.next)
			if got == nil || got == cfg || got.LDAPTrust() != test.next || cfg.LDAPTrust() != test.current ||
				!got.ldapPageSizeDefaulted || got.Kerberos == nil || got.Kerberos.JoinIdentity == nil ||
				got.Winbind == nil || got.Winbind.Enabled == nil || got.AutomountSync == nil ||
				got.AutomountSync.IdleTimeout == nil || len(got.AutomountSync.AllowedMountRoots) != 1 {
				t.Fatal("trust replacement lost snapshot shape, provenance or pointer ownership")
			}
			inherited := snapshotForTest(t, got)
			if inherited.LDAPTrust() != test.next {
				t.Fatal("ordinary snapshot cloned or discarded cached trust")
			}
			got.Kerberos.Principal = "changed"
			got.Kerberos.JoinIdentity.KVNO = 7
			*got.Winbind.Enabled = false
			got.AutomountSync.AllowedMountRoots[0] = "/changed"
			*got.AutomountSync.IdleTimeout = AutomountDuration(1)
			if cfg.Kerberos.Principal != "original" || cfg.Kerberos.JoinIdentity.KVNO != 0 ||
				!*cfg.Winbind.Enabled || cfg.AutomountSync.AllowedMountRoots[0] != "/home" ||
				*cfg.AutomountSync.IdleTimeout != 0 || cfg.LDAPTrust() != test.current {
				t.Fatal("trust replacement aliased mutable source policy")
			}
		})
	}
}

func TestReadOnlyAutomountValidationSnapshotIsolation(t *testing.T) {
	for _, test := range []struct {
		name    string
		policy  *IdentityQueriesConfig
		wantErr bool
	}{
		{name: "omitted"},
		{name: "valid", policy: &IdentityQueriesConfig{Automount: QueryAutomountConfig{
			Enabled: true, Schema: "sun", BaseDN: "OU=Maps,DC=example,DC=test", MasterMap: "auto.master",
		}}},
		{name: "invalid", policy: &IdentityQueriesConfig{Automount: QueryAutomountConfig{Schema: "invalid"}}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			worker := &AutomountSyncConfig{Enabled: true, MasterMap: "worker.master", AllowedMountRoots: []string{"/home"}}
			cfg := &Config{Domain: DomainConfig{DNSDomain: "example.test"}, IdentityQueries: test.policy, AutomountSync: worker}
			before, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := cfg.EffectiveQueryAutomount()
			if (err != nil) != test.wantErr {
				t.Fatalf("read-only policy validation: got %v, want error %t", err, test.wantErr)
			}
			var want QueryAutomountConfig
			if test.policy != nil {
				want = test.policy.Automount
			}
			if got != want {
				t.Fatal("read-only validation rewrote query policy")
			}
			after, err := json.Marshal(cfg)
			if err != nil || !bytes.Equal(before, after) || cfg.AutomountSync != worker {
				t.Fatal("read-only validation changed the synchronization owner", err)
			}
		})
	}
}

func TestSnapshotConsumerNilAdmission(t *testing.T) {
	t.Run("reload", func(t *testing.T) {
		for _, test := range []struct {
			name           string
			previous, next *Config
		}{
			{name: "both"},
			{name: "previous", next: &Config{}},
			{name: "next", previous: &Config{}},
		} {
			t.Run(test.name, func(t *testing.T) {
				if err := test.previous.ValidateReload(test.next); err == nil || err.Error() != "reload requires two configuration snapshots" {
					t.Fatal("nil reload input changed admission outcome", err)
				}
			})
		}
	})
	var cfg *Config
	for _, test := range []struct {
		name    string
		resolve func(string, []keytabutil.EntryMetadata) (*Config, keytabutil.Selection, error)
		wantErr string
	}{
		{name: "proxy", resolve: cfg.ResolveProxyPrincipal, wantErr: "configuration is required"},
		{name: "windows", resolve: cfg.ResolveWindowsPrincipal, wantErr: "Windows settings require runtime.profile: windows_proxy"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, selection, err := test.resolve("host", nil)
			if got != nil || !reflect.DeepEqual(selection, keytabutil.Selection{}) || err == nil || err.Error() != test.wantErr {
				t.Fatal("nil principal input changed admission outcome", got, selection, err)
			}
		})
	}
}

func TestPrincipalSnapshotProvenanceIsolation(t *testing.T) {
	for _, source := range []string{"hostname", "join_metadata"} {
		t.Run(source, func(t *testing.T) {
			cfg := windowsPlan(t, "")
			cfg.principalSelection.Source = source
			got, selection, err := cfg.ResolveProxyPrincipal("webhost", []keytabutil.EntryMetadata{{
				Realm: "EXAMPLE.TEST", Components: []string{"RENAMED$"}, Enctype: 18, KeyLength: 32,
			}})
			if err != nil || got == nil || got.Kerberos == nil {
				t.Fatal("principal snapshot failed", err)
			}
			if got == cfg || got.Kerberos == cfg.Kerberos || got.Kerberos.Principal != "RENAMED$@EXAMPLE.TEST" ||
				selection.Source != source || !selection.HostnameMismatch || got.principalSelection != selection ||
				cfg.Kerberos.Principal != "" || cfg.principalSelection.Source != source {
				t.Fatal("principal snapshot changed ownership or selection provenance")
			}
		})
	}
}

func TestPrincipalSnapshotRejections(t *testing.T) {
	for _, test := range []struct {
		name            string
		mutate          func(*Config)
		missingMetadata bool
	}{
		{name: "backend", mutate: func(c *Config) { c.Kerberos.CredentialBackend = "unknown" }},
		{name: "listener", mutate: func(c *Config) {
			c.Listeners = &ListenersConfig{DNS: &ListenerConfig{Port: pointer(-1)}}
		}},
		{name: "kerberos", mutate: func(c *Config) { c.Kerberos = nil }},
		{name: "metadata", mutate: func(*Config) {}, missingMetadata: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := windowsPlan(t, "")
			test.mutate(cfg)
			before, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			entries := []keytabutil.EntryMetadata{{
				Realm: "EXAMPLE.TEST", Components: []string{"RENAMED$"}, Enctype: 18, KeyLength: 32,
			}}
			if test.missingMetadata {
				entries = nil
			}
			got, selection, err := cfg.ResolveProxyPrincipal("webhost", entries)
			if err == nil || got != nil || !reflect.DeepEqual(selection, keytabutil.Selection{}) {
				t.Fatal("invalid principal input produced a snapshot", got, selection, err)
			}
			after, err := json.Marshal(cfg)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("rejected principal input changed its source", err)
			}
		})
	}
}

func TestParseConfigPlanRetainsValidatedSnapshot(t *testing.T) {
	body := []byte("runtime:\n  profile: windows_proxy\ndomain:\n  dns_domain: EXAMPLE.TEST\n")
	before := bytes.Clone(body)
	cfg, err := ParseConfigPlan(body)
	if err != nil || cfg.Domain.DNSDomain != "example.test" || !bytes.Equal(body, before) {
		t.Fatal("snapshot parsing changed bytes or configuration semantics", err)
	}
	for _, invalid := range [][]byte{
		nil, make([]byte, (1<<20)+1), []byte("unknown: true\n"),
		append(bytes.Clone(body), []byte("---\nruntime: {}\n")...),
	} {
		if _, err := ParseConfigPlan(invalid); err == nil {
			t.Fatal("invalid snapshot was accepted")
		}
	}
}
