package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
)

func pointer[T any](value T) *T { return &value }

func snapshotForTest(t *testing.T, cfg *Config) *Config {
	t.Helper()
	snapshot := cfg.Snapshot()
	if snapshot == nil {
		t.Fatal("snapshot lost the configuration")
	}
	return snapshot
}

func TestConfigSnapshotNilReceiver(t *testing.T) {
	if snapshot := (*Config)(nil).Snapshot(); snapshot != nil {
		t.Fatal("nil configuration produced a nonnil snapshot")
	}
}

func windowsPlan(t *testing.T, fields string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "runtime:\n  profile: windows_proxy\ndomain:\n  dns_domain: EXAMPLE.TEST.\n" + fields
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigPlan(nil, path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestValidateProfileOrder(t *testing.T) {
	tests := []struct {
		name  string
		cfg   *Config
		want  string
		cause string
	}{
		{name: "nil configuration", want: "configuration is required"},
		{
			name: "automount precedes join identity and backend",
			cfg: &Config{
				Runtime:       RuntimeConfig{Profile: WindowsProxyProfile},
				AutomountSync: &AutomountSyncConfig{Enabled: true},
				Kerberos:      &KerberosConfig{JoinIdentityFile: "relative", CredentialBackend: "invalid"},
			},
			want: "automount_sync.enabled requires Linux and runtime.profile: linux_winbind",
		},
		{
			name: "join profile precedes invalid path and backend",
			cfg: &Config{
				Runtime:  RuntimeConfig{Profile: WindowsProxyProfile},
				Kerberos: &KerberosConfig{JoinIdentityFile: "relative", CredentialBackend: "invalid"},
			},
			want: "kerberos.join_identity_file is supported only on Linux",
		},
		{
			name: "linux join path precedes backend",
			cfg:  &Config{Kerberos: &KerberosConfig{JoinIdentityFile: "relative", CredentialBackend: "invalid"}},
			want: "kerberos.join_identity_file must be an absolute valid path",
		},
		{
			name: "backend parse precedes unknown profile",
			cfg: &Config{
				Runtime:  RuntimeConfig{Profile: "unknown"},
				Kerberos: &KerberosConfig{CredentialBackend: "invalid"},
			},
			want:  "validate profile credential policy: kerberos.credential_backend must be keytab or sspi",
			cause: "kerberos.credential_backend must be keytab or sspi",
		},
		{
			name: "sspi profile precedes keytab principal and bind",
			cfg: &Config{
				Kerberos: &KerberosConfig{CredentialBackend: "sspi", Keytab: "missing", Principal: "test"},
				LDAP:     LDAPConfig{BindDN: "synthetic"},
			},
			want: "SSPI credentials require runtime.profile: windows_proxy",
		},
		{
			name: "sspi principal precedes bind",
			cfg: &Config{
				Runtime:  RuntimeConfig{Profile: WindowsProxyProfile},
				Kerberos: &KerberosConfig{CredentialBackend: "sspi", Principal: "test"},
				LDAP:     LDAPConfig{BindPassword: "synthetic"},
			},
			want: "SSPI credentials do not accept kerberos.keytab or kerberos.principal",
		},
		{
			name: "sspi bind precedes windows query policy",
			cfg: &Config{
				Runtime:         RuntimeConfig{Profile: WindowsProxyProfile},
				Kerberos:        &KerberosConfig{CredentialBackend: "sspi"},
				LDAP:            LDAPConfig{BindPassword: "synthetic"},
				IdentityQueries: &IdentityQueriesConfig{},
			},
			want: "SSPI credentials cannot fall back to LDAP simple-bind credentials",
		},
		{
			name: "windows query policy precedes winbind",
			cfg: &Config{
				Runtime:         RuntimeConfig{Profile: WindowsProxyProfile},
				IdentityQueries: &IdentityQueriesConfig{},
				Winbind:         &WinbindConfig{Enabled: pointer(false)},
			},
			want: "identity_queries is unsupported in windows_proxy",
		},
		{
			name: "windows rejects even disabled winbind",
			cfg:  &Config{Runtime: RuntimeConfig{Profile: WindowsProxyProfile}, Winbind: &WinbindConfig{Enabled: pointer(false)}},
			want: "winbind configuration is unsupported in windows_proxy",
		},
		{
			name: "linux event log precedes ldap",
			cfg:  &Config{Logging: &LoggingConfig{EventLog: EventLogConfig{Enabled: pointer(false)}}},
			want: "logging.eventlog is unsupported on Linux; use native journal/stdout, file or syslog logging",
		},
		{
			name: "linux tls flag precedes protection",
			cfg:  &Config{LDAP: LDAPConfig{Protection: "gss_seal"}},
			want: "ldap.use_tls: false is no longer supported; verified LDAP TLS is required",
		},
		{
			name: "linux ldap protection precedes ownership",
			cfg: &Config{
				LDAP:       LDAPConfig{UseTLS: true, Protection: "gss_seal"},
				Winbind:    &WinbindConfig{Enabled: pointer(false)},
				SocketPath: "legacy",
			},
			want: "linux_winbind currently supports only ldap.protection: tls",
		},
		{
			name: "linux legacy ownership precedes nss ownership",
			cfg: &Config{
				LDAP:       LDAPConfig{UseTLS: true, HomeDirBase: "homes"},
				Winbind:    &WinbindConfig{Enabled: pointer(false)},
				SocketPath: "legacy",
			},
			want: "legacy winbind socket/protocol/local SID settings require winbind.enabled: true",
		},
		{
			name: "linux nss ownership requires an endpoint",
			cfg: &Config{
				LDAP:    LDAPConfig{UseTLS: true},
				Winbind: &WinbindConfig{Enabled: pointer(false)},
				Domain:  DomainConfig{NetbiosName: "EXAMPLE"},
			},
			want: "NSS home/domain settings require an enabled legacy or read-only identity query endpoint",
		},
		{
			name: "unknown profile after shared policies",
			cfg:  &Config{Runtime: RuntimeConfig{Profile: "unknown"}},
			want: "runtime.profile must be linux_winbind or windows_proxy; Linux enables LDAP with listeners.ldap.enabled",
		},
		{
			name: "implicit linux with omitted kerberos",
			cfg:  &Config{LDAP: LDAPConfig{UseTLS: true, HomeDirBase: "homes"}, SocketPath: "legacy"},
		},
		{
			name: "linux join identity path is not opened",
			cfg: &Config{
				LDAP:     LDAPConfig{UseTLS: true},
				Kerberos: &KerberosConfig{JoinIdentityFile: filepath.Join(t.TempDir(), "missing.json")},
			},
		},
		{
			name: "read-only endpoint owns nss settings without legacy winbind",
			cfg: &Config{
				LDAP:    LDAPConfig{UseTLS: true, HomeDirBase: "homes"},
				Winbind: &WinbindConfig{Enabled: pointer(false)},
				IdentityQueries: &IdentityQueriesConfig{
					Endpoints: []QueryEndpointConfig{{Enabled: true, Kind: "nslcd"}},
				},
			},
		},
		{
			name: "explicit keytab on windows",
			cfg: &Config{
				Runtime:  RuntimeConfig{Profile: WindowsProxyProfile},
				Kerberos: &KerberosConfig{CredentialBackend: "keytab", Keytab: "missing"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.cfg.validateProfile()
			if tt.want == "" {
				if got != nil {
					t.Fatalf("validateProfile() = %v, want nil", got)
				}
				return
			}
			if got == nil || got.Error() != tt.want {
				t.Fatalf("validateProfile() = %v, want %q", got, tt.want)
			}
			if tt.cause != "" {
				cause := errors.Unwrap(got)
				if cause == nil || cause.Error() != tt.cause {
					t.Fatalf("validateProfile() cause = %v, want %q", cause, tt.cause)
				}
			}
		})
	}
}

func TestValidateProfileSSPIAvailability(t *testing.T) {
	cfg := &Config{
		Runtime:  RuntimeConfig{Profile: WindowsProxyProfile},
		Kerberos: &KerberosConfig{CredentialBackend: "sspi"},
	}
	if err := cfg.validateProfile(); err != nil {
		t.Fatalf("valid Windows SSPI policy rejected: %v", err)
	}
	if err := cfg.RequireCredentialBackend(); !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatalf("RequireCredentialBackend() = %v, want %v", err, credentialbackend.ErrUnavailable)
	}
}

func TestWindowsPlanDefaultsAndRuntimeGate(t *testing.T) {
	cfg := windowsPlan(t, "")
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SocketPath != "" || cfg.LDAP.HomeDirBase != "" || cfg.Kerberos == nil || cfg.Kerberos.Keytab != "" || cfg.Kerberos.Principal != "" || !cfg.LDAP.UseTLS {
		t.Fatal("Windows plan inherited Linux paths, selected an unchecked principal or disabled TLS")
	}
	if settings.Profile != WindowsProxyProfile || settings.Domain != "example.test" ||
		settings.DNS.Port != 53 || settings.Kerberos.Port != 88 || settings.LDAP.Port != 389 ||
		!settings.DNS.Enabled || !settings.Kerberos.Enabled || !settings.LDAP.Enabled || !settings.LDAP.TrustedLocal ||
		!reflect.DeepEqual(settings.DNS.Transports, []string{"tcp", "udp"}) || !reflect.DeepEqual(settings.LDAP.Transports, []string{"tcp"}) ||
		!settings.LDAPProxy.CacheEnabled || settings.LDAPProxy.NegativeTTL != 5*time.Second ||
		settings.LDAPProxy.Auth.Mode != "single_dc" || settings.LDAPProxy.Auth.Deadline != 10*time.Second ||
		settings.LDAPProxy.Auth.MaxDCs != 3 || settings.LDAPProxy.Auth.MaxConcurrent != 64 ||
		settings.LDAPProxy.Auth.CallerRatePerSecond != 10 || settings.LDAPProxy.Auth.AccountRatePerSecond != 1 {
		t.Fatalf("wrong defaults: %+v", settings)
	}
	cache := settings.LDAPProxy.Auth.PasswordCache
	if cache != (EffectivePasswordCache{Enabled: false, FreshTTL: time.Minute, AbsoluteTTL: time.Hour, VerifierTTL: 8 * time.Hour, MaxEntries: 1000, MaxBytes: 4 << 20}) {
		t.Fatal("wrong credential defaults", cache)
	}
	logs := settings.Logging
	if !logs.EventLogEnabled || logs.SyslogEnabled || logs.FileEnabled || logs.SyslogAddress != "syslog.example.test:514" ||
		logs.SyslogTransport != "tcp" || logs.MaxSizeMiB != 10 || logs.MaxRetainedFiles != 7 || !logs.Compress ||
		logs.MaxQueueEvents != 1024 || logs.MaxQueueBytes != 4<<20 {
		t.Fatal("wrong logging defaults", logs)
	}
	if err := cfg.RequireSupportedRuntime(); runtime.GOOS == "windows" && err != nil || runtime.GOOS != "windows" && !errors.Is(err, ErrRuntimeUnsupported) {
		t.Fatal("incorrect native runtime gate", err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("runtime:\n  profile: windows_proxy\ndomain:\n  dns_domain: example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadConfig(nil, path); runtime.GOOS == "windows" && (loaded == nil || err != nil) ||
		runtime.GOOS != "windows" && (loaded != nil || !errors.Is(err, ErrRuntimeUnsupported)) {
		t.Fatal("incorrect production loader runtime gate", loaded, err)
	}
}

func TestWindowsExplicitAndDisabledPolicies(t *testing.T) {
	cfg := windowsPlan(t, `
listeners:
  dns: {enabled: false, address: "::1", port: 1053, transports: [tcp]}
  kerberos: {enabled: false, port: 1088, transports: [udp]}
  ldap: {enabled: false, port: 1389, trusted_local: false}
ldap:
  protection: gss_seal
  use_tls: false
ldap_proxy:
  cache_enabled: false
  negative_ttl: 0s
  search_bases: ["OU=Users,DC=example,DC=test"]
  allowed_attributes: [cn, member]
  auth:
    mode: race
    deadline: 30s
    max_dcs: 8
    max_concurrent: 1
    caller_rate_per_second: 1
    account_rate_per_second: 1
    password_cache: {enabled: true, fresh_ttl: 0s, absolute_ttl: 1s, max_entries: 1, max_bytes: 1024}
logging:
  eventlog: {enabled: false}
  syslog: {enabled: true, transport: tls}
  file: {enabled: true, max_size_mib: 1, max_retained_files: 1, compress: false}
  max_queue_events: 1
  max_queue_bytes: 65536
`)
	s, err := cfg.EffectiveWindowsSettings()
	if err != nil || s.DNS.Enabled || s.Kerberos.Enabled || s.LDAP.Enabled || s.LDAP.TrustedLocal || s.LDAPProxy.CacheEnabled ||
		s.LDAPProxy.NegativeTTL != 0 || s.LDAPProxy.Auth.PasswordCache.FreshTTL != 0 || !s.LDAPProxy.Auth.PasswordCache.Enabled ||
		s.Logging.SyslogAddress != "syslog.example.test:6514" || s.Logging.Compress || s.LDAPProxy.Protection != "gss_seal" {
		t.Fatalf("explicit zero/false policy lost: %+v, %v", s, err)
	}
}

func TestWindowsPlanValidatesCommonBudgetsWithoutCredentialFiles(t *testing.T) {
	cfg := windowsPlan(t, "")
	if err := cfg.ValidatePlan(); err != nil {
		t.Fatal("unprovisioned policy planning rejected", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unprovisioned runtime validation accepted")
	}
	cfg.ServiceLimits.ShutdownTimeout = -time.Second
	if err := cfg.ValidatePlan(); err == nil || !strings.Contains(err.Error(), "service_limits") {
		t.Fatal("negative foreground drain budget accepted", err)
	}
}

func TestWindowsProtectionDependentDefaults(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			cfg := windowsPlan(t, fmt.Sprintf("ldap: {protection: %s}\n", protection))
			settings, err := cfg.EffectiveWindowsSettings()
			if err != nil || cfg.LDAP.UseTLS != (protection != "gss_seal") || settings.LDAPProxy.Protection != protection {
				t.Fatal("omitted TLS flag did not follow the selected protection", err)
			}
		})
	}
}

func TestWindowsPlanStrictYAML(t *testing.T) {
	base := "runtime:\n  profile: windows_proxy\ndomain:\n  dns_domain: example.test\n"
	for _, fields := range []string{
		"listeners: {dns: {unknown: true}}\n", "ldap_proxy: {auth: {unknown: 1}}\n",
		"logging: {syslog: {password: leaked-value}}\n", "listeners: null\n",
		"listeners: {dns: {enabled: null}}\n", "listeners: {dns: {port: null}}\n",
		"listeners: {dns: {address: \"\"}}\n", "logging: {syslog: {transport: \"\"}}\n",
		"ldap_proxy: {auth: {deadline: null}}\n", "ldap_proxy: {auth: {password_cache: {fresh_ttl: null}}}\n",
		"ldap_proxy: {auth: {password_cache: {verifier_ttl: null}}}\n",
		"ldap_proxy: {cache_enabled: yes}\n", "ldap: {use_tls: null}\n",
		"ldap: {use_tls: true}\nlogging: {eventlog: {enabled: null}}\n",
		"listeners: {dns: {port: 1}, dns: {port: 2}}\n",
		"logging: {eventlog: &event {enabled: true}, syslog: *event}\n",
		"ldap: &ldap {use_tls: false}\n",
		"kerberos: {principal: null}\n", "kerberos: {keytab: \"\"}\n", "ldap: null\n",
	} {
		t.Run(fields, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(base+fields), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfigPlan(nil, path); err == nil {
				t.Fatal("invalid or ambiguous YAML accepted")
			} else if strings.Contains(err.Error(), "leaked-value") {
				t.Fatal("YAML error exposed input value")
			}
		})
	}
	for _, body := range []string{
		"runtime: {profile: unknown}\n", "runtime: {profile: \"\"}\n", "runtime: {profile: linux_winbind}\nlisteners: {}\n",
		"ldap_proxy: {}\n", "logging: {}\n", "ldap: {protection: gss_seal}\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfigPlan(nil, path); err == nil {
			t.Fatal("invalid profile or Linux opt-in accepted", body)
		}
	}
}

func TestValidatePlanYAMLContract(t *testing.T) {
	for _, tt := range []struct {
		name, body, want string
		strict, windows  bool
	}{
		{name: "root sequence", body: "[]", want: "configuration must be a YAML mapping"},
		{name: "parser error sanitized", body: "ldap: [", want: "invalid configuration YAML"},
		{
			name: "global alias check precedes field order", body: "listeners: null\nother: &x {}\nldap: *x", windows: true,
			want: "windows_proxy configuration does not allow YAML aliases or merges",
		},
		{
			name: "global merge in unvisited field", body: "other: {<<: {}}", strict: true,
			want: "linux_winbind configuration does not allow YAML aliases or merges",
		},
		{name: "legacy ldap alias", body: "other: &x {use_tls: true}\nldap: *x"},
		{name: "legacy ldap checks selected fields only", body: "ldap: {bind_dn: '', use_tls: true}"},
		{
			name: "strict ldap checks all fields", body: "ldap: {bind_dn: '', use_tls: true}", strict: true,
			want: "ldap.bind_dn cannot be explicitly empty",
		},
		{
			name: "source order", body: "ldap: {use_tls: 'true'}\nlogging: {eventlog: {}}",
			want: "ldap.use_tls must be a YAML boolean",
		},
		{
			name: "logging special check precedes traversal", body: "logging: {syslog: null, eventlog: {}}",
			want: "logging.eventlog is unsupported on Linux",
		},
		{
			name: "credential backend special check precedes traversal", body: "kerberos: {principal: null, credential_backend: ''}", windows: true,
			want: "kerberos.credential_backend must be an explicit string: keytab or sspi",
		},
		{
			name: "mapping rule precedes null rule", body: "identity_queries: {services: null}",
			want: "identity_queries.services must be a YAML mapping",
		},
		{
			name: "nested ssh database string", body: "identity_queries: {ssh: {users: {schema: 4}}}",
			want: "identity_queries.ssh.users.schema requires a string value",
		},
		{
			name: "database field suffix retains nested match", body: "identity_queries: {services: {nested: {master_map: 4}}}",
			want: "identity_queries.services.nested.master_map requires a string value",
		},
		{
			name: "wins item shape precedes generic null", body: "identity_queries: {wins: {allowed_reverse_networks: [null]}}",
			want: "identity_queries.wins.allowed_reverse_networks requires IPv4 CIDR strings",
		},
		{
			name: "wins item path", body: "identity_queries: {wins: {allowed_reverse_networks: ['']}}",
			want: "identity_queries.wins.allowed_reverse_networks[] cannot be explicitly empty",
		},
		{
			name: "access uid tag", body: "identity_queries: {access: {ssh: {allowed_uids: ['12']}}}",
			want: "identity_queries.access.ssh.allowed_uids requires integer UIDs",
		},
		{
			name: "endpoint mode item path", body: "identity_queries: {endpoints: [{mode: 0600}]}",
			want: "identity_queries endpoint mode requires a quoted octal string",
		},
		{
			name: "legacy automount local merge", body: "automount_sync: {<<: {}}",
			want: "automount_sync does not allow YAML merges",
		},
		{
			name: "automount list keeps legacy item path", body: "automount_sync: {allowed_fstypes: [null]}",
			want: "automount_sync.allowed_fstypes requires string values",
		},
		{name: "automount scalar list spelling", body: "automount_sync: {allowed_fstypes: nfs}"},
		{name: "empty path exception", body: "identity_queries: {endpoints: [{path: ''}]}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{}
			if tt.strict {
				cfg.Listeners = &ListenersConfig{}
			}
			if tt.windows {
				cfg.Runtime.Profile = WindowsProxyProfile
			}
			err := validatePlanYAML([]byte(tt.body), cfg)
			if tt.want == "" && err == nil {
				return
			}
			if err == nil || err.Error() != tt.want {
				t.Fatalf("validatePlanYAML() = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestValidatePlanYAMLTLSDefault(t *testing.T) {
	for _, tt := range []struct {
		name, body, protection string
		initial                bool
		wantTLS                bool
		wantErr                bool
	}{
		{name: "omitted protection defaults to tls", body: "ldap: {}", wantTLS: true},
		{name: "omitted tls with sealing", body: "ldap: {protection: gss_seal}", protection: "gss_seal", initial: true},
		{
			name: "explicit tls left untouched", body: "ldap: {use_tls: true, protection: gss_seal}",
			protection: "gss_seal", initial: true, wantTLS: true,
		},
		{name: "explicit false left untouched", body: "ldap: {use_tls: false}"},
		{name: "failed document never defaults", body: "ldap: {}\nlisteners: null", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				Runtime: RuntimeConfig{Profile: WindowsProxyProfile},
				LDAP:    LDAPConfig{UseTLS: tt.initial, Protection: tt.protection},
			}
			err := validatePlanYAML([]byte(tt.body), cfg)
			if (err != nil) != tt.wantErr || cfg.LDAP.UseTLS != tt.wantTLS {
				t.Fatalf("validatePlanYAML() = %v, UseTLS = %t; want error = %t, UseTLS = %t",
					err, cfg.LDAP.UseTLS, tt.wantErr, tt.wantTLS)
			}
		})
	}
}

func TestEffectiveProxySettingsErrorOrder(t *testing.T) {
	base := windowsPlan(t, "listeners:\n  dns: {}\n  kerberos: {}\n  ldap: {}\nldap_proxy: {}\nlogging: {}\n")
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"domain before listeners", func(c *Config) {
			c.Domain.DNSDomain = "example..test"
			c.Listeners.DNS.Port = pointer(0)
		}, "domain.dns_domain has an invalid DNS label"},
		{"dns before kerberos before ldap", func(c *Config) {
			c.Listeners.DNS.Address = "localhost"
			c.Listeners.Kerberos.Port = pointer(0)
			c.Listeners.LDAP.Transports = []string{"udp"}
		}, "listeners.dns.address must be an explicit unicast or wildcard IP without a zone"},
		{"conflicts before machine policy", func(c *Config) {
			c.Listeners.LDAP.Port = pointer(53)
			c.LDAPProxy.MachineProtection = "invalid"
		}, "listeners contain conflicting address/port/transport endpoints"},
		{"machine profile before protection value", func(c *Config) {
			c.LDAPProxy.MachineProtection = "invalid"
			c.LDAPProxy.SearchBases = []string{}
		}, "ldap_proxy.machine_protection is Linux proxy-only; Windows uses ldap.protection"},
		{"search policy before auth and logging", func(c *Config) {
			c.LDAPProxy.SearchBases = []string{"DC=foreign,DC=test"}
			c.LDAPProxy.Auth.Mode = "invalid"
			c.Logging.Syslog.Transport = "udp"
		}, "ldap_proxy.search_bases must be within ldap.base_dn"},
		{"disabled syslog still checked before host integration", func(c *Config) {
			c.Logging.Syslog.Address = "logs.example.test:0"
			c.HostIntegration.SSH = true
		}, "logging.syslog.address requires a host and port 1-65535"},
		{"host integration before paths", func(c *Config) {
			c.SocketPath = "winbind"
			c.Kerberos.Keytab = "broken\npath"
		}, "windows_proxy does not support socket_path or Linux host integration"},
		{"principal before paths", func(c *Config) {
			c.Kerberos.Principal = "@"
			c.Kerberos.Keytab = "broken\npath"
		}, ""},
		{"keytab before ca file", func(c *Config) {
			c.Kerberos.Keytab = "broken\npath"
			c.LDAP.TLSCAFile = "broken\npath"
		}, "kerberos.keytab must be a valid file path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := snapshotForTest(t, base)
			tt.mutate(cfg)
			want := tt.want
			if want == "" {
				_, principalErr := keytabutil.ParsePrincipal(cfg.Kerberos.Principal, "EXAMPLE.TEST")
				if principalErr == nil {
					t.Fatal("invalid principal fixture unexpectedly parsed")
				}
				want = "kerberos.principal: " + principalErr.Error()
			}
			got, err := cfg.EffectiveProxySettings()
			if err == nil || err.Error() != want {
				t.Fatalf("EffectiveProxySettings error = %v, want %q", err, want)
			}
			if tt.want == "" {
				cause := errors.Unwrap(err)
				if cause == nil || "kerberos.principal: "+cause.Error() != want {
					t.Fatalf("principal validation lost its cause: %v", err)
				}
			}
			if !reflect.DeepEqual(got, ProxySettings{}) {
				t.Fatalf("EffectiveProxySettings returned partial settings on error: %+v", got)
			}
		})
	}
}

func TestEffectiveProxySettingsListenerOverlap(t *testing.T) {
	base := windowsPlan(t, "listeners:\n  dns: {}\n  kerberos: {}\n")
	tests := []struct {
		name        string
		dnsAddress  string
		krbAddress  string
		krbProtocol string
		disabled    bool
		conflicts   bool
	}{
		{"same address and transport", "127.0.0.1", "127.0.0.1", "tcp", false, true},
		{"same address disjoint transports", "127.0.0.1", "127.0.0.1", "udp", false, false},
		{"distinct addresses", "127.0.0.1", "127.0.0.2", "tcp", false, false},
		{"ipv4 wildcard", "0.0.0.0", "127.0.0.1", "tcp", false, true},
		{"ipv6 wildcard", "::1", "::", "tcp", false, true},
		{"cross-family wildcards", "0.0.0.0", "::", "tcp", false, false},
		{"disabled peer", "127.0.0.1", "127.0.0.1", "tcp", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := snapshotForTest(t, base)
			dns, kerberos := cfg.Listeners.DNS, cfg.Listeners.Kerberos
			dns.Address, kerberos.Address = tt.dnsAddress, tt.krbAddress
			dns.Port, kerberos.Port = pointer(1053), pointer(1053)
			dns.Transports, kerberos.Transports = []string{"tcp"}, []string{tt.krbProtocol}
			dns.AllowedClients = []string{"192.0.2.23/24", "127.0.0.1/8"}
			kerberos.AllowedClients = []string{"::1/128"}
			kerberos.Enabled = pointer(!tt.disabled)
			got, err := cfg.EffectiveProxySettings()
			if tt.conflicts {
				if err == nil || err.Error() != "listeners contain conflicting address/port/transport endpoints" {
					t.Fatalf("EffectiveProxySettings error = %v, want listener conflict", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"127.0.0.0/8", "192.0.2.0/24"}; !reflect.DeepEqual(got.DNS.AllowedClients, want) {
				t.Fatalf("allowed clients = %v, want %v", got.DNS.AllowedClients, want)
			}
			if dns.AllowedClients[0] != "192.0.2.23/24" || dns.AllowedClients[1] != "127.0.0.1/8" {
				t.Fatalf("input allowed clients changed: %v", dns.AllowedClients)
			}
		})
	}
}

func TestWindowsPolicyValidation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"bad IP", func(c *Config) { c.Listeners.DNS.Address = "localhost" }},
		{"IPv4 mapped", func(c *Config) { c.Listeners.DNS.Address = "::ffff:127.0.0.1" }},
		{"zone", func(c *Config) { c.Listeners.DNS.Address = "fe80::1%eth0" }},
		{"multicast", func(c *Config) { c.Listeners.DNS.Address = "224.0.0.1" }},
		{"broadcast", func(c *Config) { c.Listeners.DNS.Address = "255.255.255.255" }},
		{"keytab NUL", func(c *Config) { c.Kerberos.Keytab = "invalid\x00path" }},
		{"CA newline", func(c *Config) { c.LDAP.TLSCAFile = "invalid\npath" }},
		{"file whitespace", func(c *Config) { c.Logging.File.Path = "   " }},
		{"zero port", func(c *Config) { c.Listeners.DNS.Port = pointer(0) }},
		{"negative port", func(c *Config) { c.Listeners.DNS.Port = pointer(-1) }},
		{"large port", func(c *Config) { c.Listeners.DNS.Port = pointer(65536) }},
		{"empty transports", func(c *Config) { c.Listeners.DNS.Transports = []string{} }},
		{"duplicate transports", func(c *Config) { c.Listeners.DNS.Transports = []string{"tcp", "tcp"} }},
		{"invalid transport", func(c *Config) { c.Listeners.DNS.Transports = []string{"tls"} }},
		{"CLDAP", func(c *Config) { c.Listeners.LDAP.Transports = []string{"udp"} }},
		{"DNS trust options", func(c *Config) { c.Listeners.DNS.TrustedLocal = pointer(false) }},
		{"remote needs allowlist", func(c *Config) { c.Listeners.LDAP.Address = "192.0.2.1" }},
		{"wildcard", func(c *Config) { c.Listeners.DNS.Address = "0.0.0.0" }},
		{"remote trusted local", func(c *Config) {
			c.Listeners.LDAP.Address = "192.0.2.1"
			c.Listeners.LDAP.AllowedClients = []string{"192.0.2.0/24"}
			c.Listeners.LDAP.TrustedLocal = pointer(true)
		}},
		{"invalid clients", func(c *Config) { c.Listeners.DNS.AllowedClients = []string{"client.example.test"} }},
		{"certificate pair", func(c *Config) { c.Listeners.LDAP.TLSCertificate = "cert.pem" }},
		{"port conflict", func(c *Config) { c.Listeners.LDAP.Port = pointer(53) }},
		{"wildcard conflict", func(c *Config) {
			c.Listeners.DNS.Address = "0.0.0.0"
			c.Listeners.DNS.AllowedClients = []string{"192.0.2.0/24"}
			c.Listeners.Kerberos.Port = pointer(53)
		}},
		{"unprotected LDAP", func(c *Config) { c.LDAP.UseTLS = false }},
		{"sign only", func(c *Config) { c.LDAP.Protection = "gss_sign" }},
		{"inconsistent seal", func(c *Config) { c.LDAP.Protection = "gss_seal" }},
		{"machine simple bind", func(c *Config) { c.LDAP.BindDN = "synthetic" }},
		{"negative TTL", func(c *Config) { c.LDAPProxy.NegativeTTL = pointer(-time.Second) }},
		{"long negative TTL", func(c *Config) { c.LDAPProxy.NegativeTTL = pointer(6 * time.Second) }},
		{"empty bases", func(c *Config) { c.LDAPProxy.SearchBases = []string{} }},
		{"too many bases", func(c *Config) { c.LDAPProxy.SearchBases = make([]string, 65) }},
		{"foreign base", func(c *Config) { c.LDAPProxy.SearchBases = []string{"DC=foreign,DC=test"} }},
		{"malformed base", func(c *Config) { c.LDAPProxy.SearchBases = []string{"malformed"} }},
		{"empty attributes", func(c *Config) { c.LDAPProxy.AllowedAttributes = []string{} }},
		{"too many attributes", func(c *Config) { c.LDAPProxy.AllowedAttributes = make([]string, 129) }},
		{"sensitive", func(c *Config) { c.LDAPProxy.AllowedAttributes = []string{"msLAPS-Password"} }},
		{"attribute alias", func(c *Config) { c.LDAPProxy.AllowedAttributes = []string{"1.2.3"} }},
		{"wildcard projection", func(c *Config) { c.LDAPProxy.AllowedAttributes = []string{"*"} }},
		{"duplicate projection", func(c *Config) { c.LDAPProxy.AllowedAttributes = []string{"cn", "CN"} }},
		{"bad mode", func(c *Config) { c.LDAPProxy.Auth.Mode = "all_dcs" }},
		{"short deadline", func(c *Config) { c.LDAPProxy.Auth.Deadline = pointer(time.Millisecond) }},
		{"long deadline", func(c *Config) { c.LDAPProxy.Auth.Deadline = pointer(31 * time.Second) }},
		{"zero max DCs", func(c *Config) { c.LDAPProxy.Auth.MaxDCs = pointer(0) }},
		{"large max DCs", func(c *Config) { c.LDAPProxy.Auth.MaxDCs = pointer(9) }},
		{"zero races", func(c *Config) { c.LDAPProxy.Auth.MaxConcurrent = pointer(0) }},
		{"large races", func(c *Config) { c.LDAPProxy.Auth.MaxConcurrent = pointer(4097) }},
		{"zero caller rate", func(c *Config) { c.LDAPProxy.Auth.CallerRatePerSecond = pointer(0) }},
		{"large account rate", func(c *Config) { c.LDAPProxy.Auth.AccountRatePerSecond = pointer(1001) }},
		{"large caller rate", func(c *Config) { c.LDAPProxy.Auth.CallerRatePerSecond = pointer(1001) }},
		{"zero account rate", func(c *Config) { c.LDAPProxy.Auth.AccountRatePerSecond = pointer(0) }},
		{"negative fresh TTL", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.FreshTTL = pointer(-time.Second) }},
		{"large fresh TTL", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.FreshTTL = pointer(301 * time.Second) }},
		{"small absolute TTL", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.AbsoluteTTL = pointer(time.Millisecond) }},
		{"large absolute TTL", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.AbsoluteTTL = pointer(24*time.Hour + time.Second) }},
		{"short verifier retention", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.VerifierTTL = pointer(59 * time.Minute) }},
		{"large verifier retention", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.VerifierTTL = pointer(7*24*time.Hour + time.Second) }},
		{"fresh exceeds absolute", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.AbsoluteTTL = pointer(59 * time.Second) }},
		{"zero entries", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.MaxEntries = pointer(0) }},
		{"large entries", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.MaxEntries = pointer(100001) }},
		{"large password bytes", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.MaxBytes = pointer(int64(1<<30 + 1)) }},
		{"small bytes", func(c *Config) { c.LDAPProxy.Auth.PasswordCache.MaxBytes = pointer(int64(1023)) }},
		{"UDP syslog", func(c *Config) { c.Logging.Syslog.Transport = "udp" }},
		{"syslog port", func(c *Config) { c.Logging.Syslog.Address = "logs.example.test:0" }},
		{"syslog no port", func(c *Config) { c.Logging.Syslog.Address = "logs.example.test" }},
		{"syslog URL", func(c *Config) { c.Logging.Syslog.Address = "tcp://logs.example.test:514" }},
		{"syslog wildcard", func(c *Config) { c.Logging.Syslog.Address = "0.0.0.0:514" }},
		{"syslog broadcast", func(c *Config) { c.Logging.Syslog.Address = "255.255.255.255:514" }},
		{"syslog pair", func(c *Config) { c.Logging.Syslog.Transport = "tls"; c.Logging.Syslog.TLSCertificate = "cert.pem" }},
		{"syslog TLS ignored", func(c *Config) { c.Logging.Syslog.TLSCAFile = "ca.pem" }},
		{"no emergency channel", func(c *Config) { c.Logging.EventLog.Enabled = pointer(false) }},
		{"zero file size", func(c *Config) { c.Logging.File.MaxSizeMiB = pointer(0) }},
		{"large file size", func(c *Config) { c.Logging.File.MaxSizeMiB = pointer(1025) }},
		{"zero retention", func(c *Config) { c.Logging.File.MaxRetainedFiles = pointer(0) }},
		{"large retention", func(c *Config) { c.Logging.File.MaxRetainedFiles = pointer(1001) }},
		{"zero events", func(c *Config) { c.Logging.MaxQueueEvents = pointer(0) }},
		{"large events", func(c *Config) { c.Logging.MaxQueueEvents = pointer(65537) }},
		{"large queue", func(c *Config) { c.Logging.MaxQueueBytes = pointer(int64(64<<20 + 1)) }},
		{"small queue", func(c *Config) { c.Logging.MaxQueueBytes = pointer(int64(65535)) }},
		{"invalid domain", func(c *Config) { c.Domain.DNSDomain = "example..test" }},
		{"IP domain", func(c *Config) { c.Domain.DNSDomain = "192.0.2.1" }},
		{"socket", func(c *Config) { c.SocketPath = "/tmp/winbind" }},
		{"host ownership", func(c *Config) { c.HostIntegration.SSH = true }},
	}
	base := windowsPlan(t, "listeners:\n  dns: {}\n  kerberos: {}\n  ldap: {}\nldap_proxy: {}\nlogging: {}\n")
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := snapshotForTest(t, base)
			test.mutate(cfg)
			if _, err := cfg.EffectiveWindowsSettings(); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Listeners.DNS.Port = pointer(1); c.Listeners.Kerberos.Port = pointer(65535) },
		func(c *Config) { c.Listeners.DNS.Port = pointer(389); c.Listeners.DNS.Transports = []string{"udp"} },
		func(c *Config) { c.Listeners.DNS.Enabled = pointer(false); c.Listeners.DNS.Port = pointer(389) },
		func(c *Config) { c.Listeners.DNS.Address = "::1"; c.Listeners.DNS.Port = pointer(389) },
		func(c *Config) {
			c.Listeners.LDAP.Address = "192.0.2.1"
			c.Listeners.LDAP.AllowedClients = []string{"192.0.2.1/24"}
		},
		func(c *Config) { c.Logging.Syslog.Address = "[::1]:6514"; c.Logging.Syslog.Transport = "tls" },
		func(c *Config) {
			c.Domain.DNSDomain, c.LDAP.BaseDN = "EXAMPLE.TEST.", ""
			c.LDAPProxy.SearchBases = nil
		},
		func(c *Config) {
			a := &c.LDAPProxy.Auth
			a.Deadline, a.MaxDCs, a.MaxConcurrent = pointer(30*time.Second), pointer(8), pointer(4096)
			a.CallerRatePerSecond, a.AccountRatePerSecond = pointer(1000), pointer(1000)
			a.PasswordCache.FreshTTL, a.PasswordCache.AbsoluteTTL = pointer(300*time.Second), pointer(900*time.Second)
			a.PasswordCache.VerifierTTL = pointer(7 * 24 * time.Hour)
			a.PasswordCache.MaxEntries, a.PasswordCache.MaxBytes = pointer(100000), pointer(int64(1<<30))
			c.Logging.File.MaxSizeMiB, c.Logging.File.MaxRetainedFiles = pointer(1024), pointer(1000)
			c.Logging.MaxQueueEvents, c.Logging.MaxQueueBytes = pointer(65536), pointer(int64(64<<20))
			c.LDAPProxy.SearchBases = make([]string, 64)
			for index := range c.LDAPProxy.SearchBases {
				c.LDAPProxy.SearchBases[index] = c.LDAP.BaseDN
			}
			c.LDAPProxy.AllowedAttributes = make([]string, 128)
			for index := range c.LDAPProxy.AllowedAttributes {
				c.LDAPProxy.AllowedAttributes[index] = fmt.Sprintf("attr%d", index)
			}
		},
	} {
		cfg := snapshotForTest(t, base)
		mutate(cfg)
		if _, err := cfg.EffectiveWindowsSettings(); err != nil {
			t.Fatal("valid boundary policy rejected", err)
		}
	}
}

func TestWindowsSnapshotReloadAndSafeSettings(t *testing.T) {
	cfg := windowsPlan(t, `
listeners:
  dns: {enabled: true, port: 1053, transports: [tcp, udp], allowed_clients: ["127.0.0.0/8"]}
  ldap: {trusted_local: true}
ldap_proxy:
  cache_enabled: true
  negative_ttl: 5s
  search_bases: ["DC=example,DC=test"]
  allowed_attributes: [cn]
  auth:
    deadline: 10s
    max_dcs: 3
    max_concurrent: 64
    caller_rate_per_second: 10
    account_rate_per_second: 1
    password_cache: {enabled: false, fresh_ttl: 60s, absolute_ttl: 5m, max_entries: 1000, max_bytes: 4194304}
logging:
  eventlog: {enabled: true}
  syslog: {enabled: true}
  file: {enabled: false, max_size_mib: 10, max_retained_files: 7, compress: true}
  max_queue_events: 1024
  max_queue_bytes: 4194304
`)
	key := filepath.Join(t.TempDir(), "synthetic.keytab")
	if err := os.WriteFile(key, []byte("metadata-only validation fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Kerberos.Keytab = key
	before := snapshotForTest(t, cfg)
	snapshot := snapshotForTest(t, cfg)
	*snapshot.Listeners.DNS.Enabled, *snapshot.Listeners.DNS.Port = false, 53
	snapshot.Listeners.DNS.Transports[0], snapshot.Listeners.DNS.AllowedClients[0] = "udp", "::1/128"
	*snapshot.Listeners.LDAP.TrustedLocal = false
	*snapshot.LDAPProxy.CacheEnabled, *snapshot.LDAPProxy.NegativeTTL = false, 0
	snapshot.LDAPProxy.SearchBases[0], snapshot.LDAPProxy.AllowedAttributes[0] = "DC=other,DC=test", "name"
	a := &snapshot.LDAPProxy.Auth
	*a.Deadline, *a.MaxDCs, *a.MaxConcurrent = time.Second, 1, 1
	*a.CallerRatePerSecond, *a.AccountRatePerSecond = 1, 2
	*a.PasswordCache.Enabled, *a.PasswordCache.FreshTTL, *a.PasswordCache.AbsoluteTTL = true, 0, time.Second
	*a.PasswordCache.MaxEntries, *a.PasswordCache.MaxBytes = 1, 1024
	l := snapshot.Logging
	*l.EventLog.Enabled, *l.Syslog.Enabled, *l.File.Enabled = false, false, true
	*l.File.MaxSizeMiB, *l.File.MaxRetainedFiles, *l.File.Compress = 1, 1, false
	*l.MaxQueueEvents, *l.MaxQueueBytes = 1, 65536
	if !reflect.DeepEqual(cfg, before) {
		t.Fatal("snapshot aliases nested policy")
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { *c.LDAPProxy.Auth.Deadline = 20 * time.Second },
		func(c *Config) { *c.LDAPProxy.CacheEnabled = false },
		func(c *Config) { c.LDAPProxy.AllowedAttributes = []string{"name"} },
	} {
		next := snapshotForTest(t, cfg)
		mutate(next)
		if err := cfg.ValidateReload(next); err != nil {
			t.Fatal("generation policy incorrectly requires restart", err)
		}
	}
	for _, mutate := range []func(*Config){
		func(c *Config) {
			c.Kerberos.Principal = "WEBHOST$@EXAMPLE.TEST"
			c.principalSelection.Source = "hostname"
		},
		func(c *Config) { c.Runtime.Profile = LinuxWinbindProfile },
		func(c *Config) { *c.Listeners.DNS.Port = 2053 },
		func(c *Config) { *c.Listeners.DNS.Enabled = false },
		func(c *Config) { c.Logging.Syslog.Address = "other.example.test:514" },
	} {
		next := snapshotForTest(t, cfg)
		mutate(next)
		if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("static policy reloaded", err)
		}
	}
	invalid := snapshotForTest(t, cfg)
	*invalid.LDAPProxy.Auth.MaxDCs = 9
	if err := cfg.ValidateReload(invalid); err == nil {
		t.Fatal("invalid reloadable policy accepted")
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		t.Fatal(err)
	}
	settings.DNS.Transports[0] = "mutated"
	settings.LDAPProxy.AllowedAttributes[0] = "mutated"
	if !reflect.DeepEqual(cfg, before) {
		t.Fatal("effective settings alias raw config")
	}
	body, err := json.Marshal(settings)
	if err != nil || strings.Contains(string(body), "BindPassword") || strings.Contains(string(body), "KeyValue") {
		t.Fatal("unsafe status shape", err)
	}
	resolved, selection, err := cfg.ResolveWindowsPrincipal("webhost", []keytabutil.EntryMetadata{{Realm: "EXAMPLE.TEST", Components: []string{"RENAMED$"}, Enctype: 18, KeyLength: 32}})
	if err != nil || resolved == nil || !selection.HostnameMismatch || cfg.Kerberos.Principal != "" || resolved.Kerberos.Principal != "RENAMED$@EXAMPLE.TEST" {
		t.Fatal("principal resolution mutated template or lost mismatch", selection, err)
	}
	view, err := resolved.EffectiveWindowsSettings()
	if err != nil || view.Identity != selection {
		t.Fatal("status lost resolved identity", view.Identity, err)
	}
}
