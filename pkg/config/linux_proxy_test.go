//go:build linux

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func linuxPlan(t *testing.T, fields string) *Config {
	t.Helper()
	cfg, err := ParseOfflineConfigPlan(nil, []byte("runtime: {profile: linux_winbind}\nwinbind: {enabled: true}\ndomain: {dns_domain: EXAMPLE.TEST.}\n"+fields))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestLinuxProxyMachineProtectionPolicy(t *testing.T) {
	for _, winbind := range []bool{false, true} {
		for _, protection := range []string{"tls", "gss_seal"} {
			fields := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: %t}\nlisteners: {ldap: {enabled: true}}\n"+
				"ldap: {server: 'ldap://dc.example.test:1389', protection: tls, use_tls: true}\nldap_proxy: {machine_protection: %s}\n", winbind, protection)
			cfg, err := ParseOfflineConfigPlan(nil, []byte(fields))
			if err != nil {
				t.Fatal(err)
			}
			s, err := cfg.EffectiveLinuxSettings()
			if err != nil || s.Proxy.LDAPProxy.Protection != protection || cfg.LDAP.Protection != "tls" ||
				!cfg.LDAP.UseTLS || cfg.LDAP.Server != "ldap://dc.example.test:1389" {
				t.Fatal("proxy protection altered TLS policy or endpoint", s, err)
			}
		}
	}
	for name, fields := range map[string]string{
		"combined":            "ldap_proxy: {machine_protection: tls_gss_seal}",
		"plaintext":           "ldap_proxy: {machine_protection: plain}",
		"ntlm":                "ldap_proxy: {machine_protection: ntlm}",
		"disabled":            "listeners: {ldap: {enabled: false}}\nldap_proxy: {machine_protection: gss_seal}",
		"global-tls-disabled": "ldap: {use_tls: false}\nldap_proxy: {machine_protection: gss_seal}",
		"global-seal":         "ldap: {protection: gss_seal}\nldap_proxy: {machine_protection: gss_seal}",
		"ldaps":               "ldap: {server: 'ldaps://dc.example.test:1636'}\nldap_proxy: {machine_protection: gss_seal}",
		"windows":             "runtime: {profile: windows_proxy}\nldap_proxy: {machine_protection: tls}",
	} {
		t.Run(name, func(t *testing.T) {
			base := "domain: {dns_domain: example.test}\n"
			if name != "disabled" {
				base += "listeners: {ldap: {enabled: true}}\n"
			}
			if _, err := ParseOfflineConfigPlan(nil, []byte(base+fields)); err == nil {
				t.Fatal("unsafe machine policy accepted")
			}
		})
	}
}

func TestLinuxProxyPlanDefaultsAndSharedRuntime(t *testing.T) {
	cfg := linuxPlan(t, "")
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Profile() != LinuxWinbindProfile || !cfg.WinbindEnabled() || cfg.SocketPath != "/run/samba/winbindd/pipe" || cfg.ProtocolVersion != 33 ||
		cfg.LDAP.HomeDirBase != "/home" || !cfg.LDAP.UseTLS || cfg.LDAP.BaseDN != "DC=example,DC=test" ||
		cfg.Domain.DNSDomain != "example.test" || cfg.Kerberos.Keytab != "/etc/krb5.keytab" ||
		cfg.Kerberos.Principal != defaultMachinePrincipal("example.test", "") || cfg.Kerberos.CredentialBackend != "" {
		t.Fatalf("wrong Linux proxy defaults: %+v", cfg)
	}
	windows := windowsPlan(t, "")
	want, err := windows.EffectiveWindowsSettings()
	if err != nil {
		t.Fatal(err)
	}
	want.Profile, want.KeytabPath, want.Identity = settings.Profile, settings.KeytabPath, settings.Identity
	want.LDAP.Enabled = false
	want.Logging.EventLogEnabled, want.Logging.NativeLocalEnabled = false, true
	if !reflect.DeepEqual(settings, want) || settings.CredentialBackend != credentialbackend.Keytab {
		t.Fatalf("shared defaults diverged:\ngot  %+v\nwant %+v", settings, want)
	}
	if _, err := cfg.EffectiveWindowsSettings(); err == nil {
		t.Fatal("Linux policy accepted as Windows settings")
	}
	if err := cfg.ValidatePlan(); err != nil {
		t.Fatal("planning required provisioned files", err)
	}
	if err := cfg.RequireSupportedRuntime(); err != nil {
		t.Fatal("shared Linux runtime rejected", err)
	}
	if err := cfg.RequireLegacyRuntime(); !errors.Is(err, ErrLinuxProxyRuntimeUnavailable) {
		t.Fatal("optional policy reached the fixed-port legacy owner", err)
	}
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	keyPath := filepath.Join(filepath.Dir(path), "synthetic.keytab")
	if err := os.WriteFile(keyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("winbind: {enabled: true}\ndomain: {dns_domain: example.test}\nkerberos: {keytab: %q}\n", keyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfig(nil, path); cfg == nil || err != nil {
		t.Fatal("production loader rejected the shared runtime", err)
	}
	if owner, err := settings.Logging.NewLogger(nil, logging.Options{}); owner == nil || err != nil {
		t.Fatal("native Linux logging unavailable", err)
	} else if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxProxyExplicitSettingsAndBudgets(t *testing.T) {
	cfg := linuxPlan(t, `
kerberos:
  credential_backend: keytab
  keytab: /nonexistent/machine.keytab
  principal: ALTERNATIVE$@EXAMPLE.TEST
  service_spn: ldap/dc.example.test@EXAMPLE.TEST
  kdc_override: dc.example.test:88
  krbtgt_kdc_override: dc2.example.test:88
ldap:
  server: ldaps://dc.example.test:1636
  base_dn: OU=People,DC=example,DC=test
  protection: tls
  use_tls: true
  tls_ca_file: /nonexistent/ca.pem
  tls_revocation: strict
  disable_read_hedge: true
  page_size: 123
listeners:
  dns: {enabled: false, address: "::1", port: 1053, transports: [tcp], allowed_clients: ["::1/128"]}
  kerberos: {enabled: false, port: 1088, transports: [udp]}
  ldap: {enabled: false, port: 1389, trusted_local: false, tls_certificate: /nonexistent/server.pem, tls_private_key: /nonexistent/server-key.pem}
ldap_proxy:
  cache_enabled: false
  negative_ttl: 0s
  search_bases: ["OU=Users,OU=People,DC=example,DC=test"]
  allowed_attributes: [cn, member]
  auth:
    mode: race
    deadline: 30s
    max_dcs: 8
    max_concurrent: 7
    caller_rate_per_second: 6
    account_rate_per_second: 5
    password_cache: {enabled: true, fresh_ttl: 0s, absolute_ttl: 1s, verifier_ttl: 1h, max_entries: 2, max_bytes: 1024}
logging:
  syslog: {enabled: true, transport: tls, address: "logs.example.test:6515", tls_ca_file: /nonexistent/log-ca.pem, tls_certificate: /nonexistent/log-client.pem, tls_private_key: /nonexistent/log-client-key.pem}
  file: {enabled: true, path: /nonexistent/events.jsonl, max_size_mib: 2, max_retained_files: 3, compress: false}
  max_queue_events: 4
  max_queue_bytes: 65536
service_limits:
  max_connections: 11
  max_workers: 12
  max_bytes: 16777216
  io_timeout: 2s
  request_timeout: 3s
  shutdown_timeout: 4s
cache_limits:
  dns_max_entries: 21
  dns_max_bytes: 8192
  ldap_max_entries: 22
  ldap_max_bytes: 16384
  ldap_max_record_bytes: 1024
  ldap_ttl_seconds: 23
  max_watched_dns: 24
dns_cache: {negative_ttl_mins: 25, dns_fallback_wait_ms: 26, dns_fallback: 192.0.2.53}
`)
	s, err := cfg.EffectiveProxySettings()
	if err != nil {
		t.Fatal(err)
	}
	if s.DNS.Enabled || s.Kerberos.Enabled || s.LDAP.Enabled || s.LDAP.TrustedLocal ||
		s.DNS.Address != "::1" || s.DNS.Port != 1053 || s.Kerberos.Port != 1088 || s.LDAP.Port != 1389 ||
		!reflect.DeepEqual(s.DNS.Transports, []string{"tcp"}) || !reflect.DeepEqual(s.Kerberos.Transports, []string{"udp"}) ||
		!reflect.DeepEqual(s.DNS.AllowedClients, []string{"::1/128"}) ||
		s.LDAP.TLSCertificate != "/nonexistent/server.pem" || s.LDAP.TLSPrivateKey != "/nonexistent/server-key.pem" {
		t.Fatalf("listener options lost: %+v", s)
	}
	auth := s.LDAPProxy.Auth
	if s.LDAPProxy.CacheEnabled || s.LDAPProxy.NegativeTTL != 0 || s.LDAPProxy.Protection != "tls" ||
		!reflect.DeepEqual(s.LDAPProxy.SearchBases, cfg.LDAPProxy.SearchBases) ||
		!reflect.DeepEqual(s.LDAPProxy.AllowedAttributes, []string{"cn", "member"}) ||
		auth.Mode != "race" || auth.Deadline != 30*time.Second || auth.MaxDCs != 8 || auth.MaxConcurrent != 7 ||
		auth.CallerRatePerSecond != 6 || auth.AccountRatePerSecond != 5 ||
		auth.PasswordCache != (EffectivePasswordCache{true, 0, time.Second, time.Hour, 2, 1024}) {
		t.Fatalf("proxy options lost: %+v", s.LDAPProxy)
	}
	wantLogs := EffectiveLogging{
		NativeLocalEnabled: true, SyslogEnabled: true, SyslogTransport: "tls", SyslogAddress: "logs.example.test:6515",
		SyslogCAFile: "/nonexistent/log-ca.pem", SyslogCertFile: "/nonexistent/log-client.pem", SyslogKeyFile: "/nonexistent/log-client-key.pem",
		FileEnabled: true, FilePath: "/nonexistent/events.jsonl", MaxSizeMiB: 2, MaxRetainedFiles: 3, MaxQueueEvents: 4, MaxQueueBytes: 65536,
	}
	if s.Logging != wantLogs || s.KeytabPath != cfg.Kerberos.Keytab || s.Identity.Principal != cfg.Kerberos.Principal || s.Identity.Source != "explicit" {
		t.Fatalf("logging or identity options lost: %+v", s)
	}
	if cfg.ServiceLimits.MaxConnections != 11 || cfg.ServiceLimits.MaxWorkers != 12 || cfg.ServiceLimits.MaxBytes != 16777216 ||
		cfg.ServiceLimits.IOTimeout != 2*time.Second || cfg.ServiceLimits.RequestTimeout != 3*time.Second || cfg.ServiceLimits.ShutdownTimeout != 4*time.Second ||
		cfg.CacheLimits != (CacheLimitsConfig{21, 8192, 22, 16384, 1024, 23, 24}) ||
		cfg.DNSCache != (DNSCacheConfig{25, 26, "192.0.2.53"}) || cfg.LDAP.PageSize != 123 || !cfg.LDAP.DisableReadHedge {
		t.Fatal("shared configuration limits/options lost")
	}
	linux, err := cfg.EffectiveLinuxSettings()
	if err != nil || linux.LDAP.Server != cfg.LDAP.Server || linux.LDAP.BaseDN != cfg.LDAP.BaseDN ||
		linux.LDAP.TLSCAFile != cfg.LDAP.TLSCAFile || linux.LDAP.TLSRevocation != "strict" || !linux.LDAP.DisableReadHedge || linux.LDAP.PageSize != 123 ||
		linux.Kerberos != (LinuxKerberosSettings{"ldap/dc.example.test@EXAMPLE.TEST", "dc.example.test:88", "dc2.example.test:88"}) ||
		linux.Domain != cfg.Domain || linux.DNSCache != cfg.DNSCache {
		t.Fatalf("non-secret routing settings missing: %+v, %v", linux, err)
	}
	if err := s.CheckRiskAcknowledgments(false, true); err == nil {
		t.Fatal("race acknowledgment not enforced")
	}
	if err := s.CheckRiskAcknowledgments(true, false); err == nil {
		t.Fatal("password-cache acknowledgment not enforced")
	}
	if err := s.CheckRiskAcknowledgments(true, true); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxProxyRejectsUnsupportedAndAmbiguousConfiguration(t *testing.T) {
	for _, fields := range []string{
		"winbind: {enabled: false}\nsocket_path: /tmp/winbind\n",
		"winbind: {enabled: false}\nprotocol_version: 33\n",
		"winbind: {enabled: false}\nldap: {home_dir_base_path: /home}\n",
		"winbind: {enabled: null}\n", "winbind: {enabled: yes}\n", "winbind: null\n",
		"logging: {eventlog: {enabled: true}}\n", "logging: {eventlog: {enabled: false}}\n", "logging: {eventlog: {}}\n",
		"kerberos: {credential_backend: sspi}\n", "kerberos: {credential_backend: unknown}\n",
		"ldap: {use_tls: false}\n", "ldap: {protection: gss_seal}\n", "ldap: {protection: tls_gss_seal}\n",
		"listeners: {ldap: {enabled: true}}\nldap: {bind_dn: fixture}\n",
		"listeners: {ldap: {enabled: true}}\nldap: {bind_password: never-echo-this}\n",
		"listeners: null\n", "ldap_proxy: null\n", "logging: null\n", "kerberos: null\n",
		"listeners: {ldap: {port: null}}\n", "ldap_proxy: {cache_enabled: yes}\n",
		"listeners: {dns: &dns {port: 1053}, kerberos: *dns}\n",
		"listeners: {dns: &dns {port: 1053}, kerberos: {<<: *dns}}\n",
		"ldap_proxy: {unknown: never-echo-this}\n", "logging: {file: {enabled: true}}\n",
		"kerberos: {keytab: relative.keytab}\n", "ldap: {tls_ca_file: relative.pem}\n",
		"listeners: {ldap: {tls_certificate: /cert.pem}}\n", "listeners: {ldap: {transports: [udp]}}\n",
		"listeners: {dns: {port: 88}}\n", "listeners: {ldap: {enabled: true, address: 0.0.0.0}}\n",
		"listeners: {ldap: {address: 192.0.2.1, allowed_clients: ['192.0.2.0/24'], trusted_local: true}}\n",
	} {
		t.Run(fields, func(t *testing.T) {
			prefix := "runtime: {profile: linux_winbind}\ndomain: {dns_domain: example.test}\n"
			if !strings.HasPrefix(fields, "winbind:") {
				prefix += "winbind: {enabled: true}\n"
			}
			cfg, err := ParseOfflineConfigPlan(nil, []byte(prefix+fields))
			if cfg != nil || err == nil || strings.Contains(err.Error(), "never-echo-this") {
				t.Fatal("invalid configuration accepted or input leaked", err)
			}
		})
	}
	if _, err := ParseOfflineConfigPlan(nil, []byte("winbind: {enabled: true}\n")); err == nil {
		t.Fatal("planning without an explicit domain attempted automatic discovery")
	}
}

func TestLinuxWinbindAndLDAPEnablementCombinations(t *testing.T) {
	for _, winbind := range []bool{false, true} {
		for _, ldap := range []bool{false, true} {
			fields := fmt.Sprintf("winbind: {enabled: %t}\nlisteners: {ldap: {enabled: %t}}\n", winbind, ldap)
			t.Run(fields, func(t *testing.T) {
				cfg, err := ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\n"+fields))
				if err != nil {
					t.Fatal(err)
				}
				s, err := cfg.EffectiveLinuxSettings()
				if err != nil || s.WinbindEnabled != winbind || s.Proxy.LDAP.Enabled != ldap || cfg.LinuxLDAPProxyEnabled() != ldap {
					t.Fatalf("independent enablement lost: %+v, %v", s, err)
				}
				if !winbind && (cfg.SocketPath != "" || cfg.ProtocolVersion != 0 || cfg.LDAP.HomeDirBase != "") {
					t.Fatal("disabled winbind inherited socket/NSS defaults")
				}
				if winbind && (cfg.SocketPath == "" || cfg.ProtocolVersion != 33 || cfg.LDAP.HomeDirBase != "/home") {
					t.Fatal("enabled winbind lost defaults")
				}
				if err := cfg.RequireSupportedRuntime(); err != nil {
					t.Fatal("runtime combination unsupported", err)
				}
			})
		}
	}
	for _, fields := range []string{"", "listeners: {}", "listeners: {ldap: {}}", "listeners: {ldap: {enabled: false}}"} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\n"+fields+"\n"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := cfg.EffectiveLinuxSettings()
		if err != nil || !s.WinbindEnabled || s.Proxy.LDAP.Enabled {
			t.Fatal("default Linux listeners changed", err)
		}
	}
	if _, err := ParseOfflineConfigPlan(nil, []byte("runtime: {profile: linux_proxy}\ndomain: {dns_domain: example.test}\n")); err == nil {
		t.Fatal("obsolete Linux proxy-only profile accepted")
	}
	if _, err := windowsPlan(t, "").EffectiveLinuxSettings(); err == nil {
		t.Fatal("Windows policy accepted as Linux settings")
	}
}

func TestLinuxDNSAndKerberosEnablement(t *testing.T) {
	for _, fields := range []string{"", "listeners: {}", "listeners: {dns: {}, kerberos: {}}"} {
		t.Run("defaults/"+fields, func(t *testing.T) {
			settings, err := linuxPlan(t, fields+"\n").EffectiveLinuxSettings()
			if err != nil {
				t.Fatal(err)
			}
			for _, listener := range []EffectiveListener{settings.Proxy.DNS, settings.Proxy.Kerberos} {
				if !listener.Enabled || listener.Address != "127.0.0.1" ||
					!reflect.DeepEqual(listener.Transports, []string{"tcp", "udp"}) {
					t.Fatal("localhost proxy defaults changed", listener)
				}
			}
			if settings.Proxy.DNS.Port != 53 || settings.Proxy.Kerberos.Port != 88 ||
				!settings.WinbindEnabled || settings.Proxy.LDAP.Enabled {
				t.Fatal("default ports or independent winbind/LDAP defaults changed", settings)
			}
		})
	}
	for _, dns := range []bool{false, true} {
		for _, kerberos := range []bool{false, true} {
			t.Run(fmt.Sprintf("dns%t-kerberos%t", dns, kerberos), func(t *testing.T) {
				cfg := linuxPlan(t, fmt.Sprintf("listeners: {dns: {enabled: %t}, kerberos: {enabled: %t}}\n", dns, kerberos))
				settings, err := cfg.EffectiveLinuxSettings()
				if err != nil {
					t.Fatal(err)
				}
				if settings.Proxy.DNS.Enabled != dns || settings.Proxy.Kerberos.Enabled != kerberos ||
					!settings.WinbindEnabled || settings.Proxy.LDAP.Enabled {
					t.Fatal("DNS/Kerberos switches are not independent", settings)
				}
			})
		}
	}
}

func TestLinuxProxyValidationAndSnapshotIsolation(t *testing.T) {
	cfg := linuxPlan(t, "listeners: {dns: {port: 1053, transports: [tcp, udp], allowed_clients: ['127.0.0.1/8']}}\nldap_proxy: {allowed_attributes: [cn], auth: {max_dcs: 3}}\nlogging: {file: {max_size_mib: 10}}\n")
	before := snapshotForTest(t, cfg)
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		t.Fatal(err)
	}
	settings.DNS.Transports[0] = "changed"
	settings.DNS.AllowedClients[0] = "changed"
	settings.LDAPProxy.AllowedAttributes[0] = "changed"
	if !reflect.DeepEqual(cfg, before) {
		t.Fatal("effective settings alias configuration")
	}
	snapshot := snapshotForTest(t, cfg)
	*snapshot.Winbind.Enabled = false
	*snapshot.Listeners.DNS.Port = 1054
	snapshot.Listeners.DNS.Transports[0] = "changed"
	snapshot.LDAPProxy.AllowedAttributes[0] = "changed"
	*snapshot.LDAPProxy.Auth.MaxDCs = 4
	*snapshot.Logging.File.MaxSizeMiB = 20
	if !reflect.DeepEqual(cfg, before) {
		t.Fatal("proxy snapshot aliases configuration")
	}

	for _, mutate := range []func(*Config){
		func(c *Config) { c.CacheLimits.LDAPMaxRecordBytes = c.CacheLimits.LDAPMaxBytes + 1 },
		func(c *Config) { c.ServiceLimits.MaxWorkers = -1 },
		func(c *Config) { c.LDAP.TLSRevocation = "best_effort" },
		func(c *Config) { c.LDAPProxy.NegativeTTL = new(6 * time.Second) },
		func(c *Config) { c.LDAPProxy.SearchBases = []string{"DC=foreign,DC=test"} },
		func(c *Config) { c.LDAPProxy.AllowedAttributes = []string{"msLAPS-Password"} },
		func(c *Config) { c.LDAPProxy.Auth.MaxDCs = new(9) },
		func(c *Config) { c.LDAPProxy.Auth.PasswordCache.MaxEntries = new(0) },
		func(c *Config) { c.Logging.MaxQueueBytes = new(int64(1)) },
		func(c *Config) { c.Logging.Syslog.Transport = "udp" },
		func(c *Config) { c.Logging.File.Path = "relative.jsonl" },
	} {
		next := snapshotForTest(t, cfg)
		mutate(next)
		if err := next.ValidatePlan(); err == nil {
			t.Fatal("invalid programmatic proxy policy accepted")
		}
	}
	if encoded, err := json.Marshal(settings); err != nil || strings.Contains(string(encoded), "bind_password") {
		t.Fatal("effective metadata serialization failed or exposed credentials", err)
	}
}

func TestLinuxPlanningRoutingCannotExposeEmbeddedCredentials(t *testing.T) {
	for _, field := range []string{
		"ldap: {server: 'ldap://user:never-echo-this@dc.example.test:389'}",
		"ldap: {server: 'ldaps://dc.example.test:0'}",
		"ldap: {server: 'ldap://dc.example.test/search?never-echo-this'}",
		"kerberos: {kdc_override: 'tcp://user:never-echo-this@dc.example.test:88'}",
		"kerberos: {krbtgt_kdc_override: 'udp://dc.example.test:88/?never-echo-this'}",
		"kerberos: {kdc_override: 'dc.example.test:65536'}",
	} {
		t.Run(field, func(t *testing.T) {
			keytabField := fmt.Sprintf("keytab: %q", filepath.Join(t.TempDir(), "synthetic.keytab"))
			routing := field
			if strings.HasPrefix(routing, "kerberos: {") {
				routing = strings.Replace(routing, "kerberos: {", "kerberos: {"+keytabField+", ", 1)
			} else {
				routing += "\nkerberos: {" + keytabField + "}"
			}
			body := "domain: {dns_domain: example.test}\nwinbind: {enabled: true}\n" + routing + "\n"
			for _, parse := range []func([]byte) (*Config, error){func(data []byte) (*Config, error) { return ParseConfigPlan(nil, data) }, func(data []byte) (*Config, error) { return ParseOfflineConfigPlan(nil, data) }} {
				if cfg, err := parse([]byte(body)); cfg != nil || err == nil || strings.Contains(err.Error(), "never-echo-this") {
					t.Fatal("secret-bearing/invalid routing accepted or leaked", err)
				}
			}
		})
	}
	for _, override := range []string{"dc.example.test", "dc.example.test:88", "udp://dc.example.test:88", "tcp://[2001:db8::1]:88"} {
		if err := validateLinuxKDCOverride(override); err != nil {
			t.Fatal("valid routing rejected", override, err)
		}
	}
}

func TestLinuxLegacyConfigurationAndAuthenticationDefaultsUnchanged(t *testing.T) {
	body := []byte("domain: {dns_domain: example.test}\nldap: {bind_dn: fixture, bind_password: fixture}\n")
	implicit, err := ParseConfigPlan(nil, body)
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := ParseConfigPlan(nil, append([]byte("runtime: {profile: linux_winbind}\n"), body...))
	if err != nil {
		t.Fatal(err)
	}
	explicit.Runtime.Profile = ""
	if !reflect.DeepEqual(implicit, explicit) || implicit.Profile() != LinuxWinbindProfile || implicit.IsProxyProfile() ||
		implicit.SocketPath != "/run/samba/winbindd/pipe" || implicit.ProtocolVersion != 33 || implicit.LDAP.HomeDirBase != "/home" ||
		!implicit.LDAP.UseTLS || implicit.LDAPProxy != nil || implicit.Listeners != nil || implicit.Logging != nil {
		t.Fatal("omitted profile changed legacy Linux behavior")
	}
	if runtimeErr := implicit.RequireSupportedRuntime(); runtimeErr != nil {
		t.Fatal("legacy runtime gated", runtimeErr)
	}
	settings, err := implicit.EffectiveLinuxSettings()
	if err != nil || !settings.WinbindEnabled || settings.Proxy.LDAP.Enabled {
		t.Fatal("legacy effective settings changed default listeners", err)
	}
	for _, field := range []string{"listeners: {}", "ldap_proxy: {}", "logging: {}"} {
		planned, err := ParseConfigPlan(nil, append(append([]byte(nil), body...), []byte(field+"\n")...))
		if err != nil || !errors.Is(planned.RequireLegacyRuntime(), ErrLinuxProxyRuntimeUnavailable) {
			t.Fatal("optional policy silently ignored by legacy runtime", field, err)
		}
	}
}
