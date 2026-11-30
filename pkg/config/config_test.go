//go:build !windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestMandatoryLDAPTLSDefaultsAndMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, test := range []struct {
		option string
		valid  bool
	}{
		{"", true},
		{"  use_tls: true\n  protection: tls\n  tls_revocation: none\n", true},
		{"  tls_revocation: strict\n", true},
		{"  use_tls: false\n", false},
		{"  protection: plaintext\n", false},
		{"  tls_revocation: best-effort\n", false},
	} {
		body := "domain:\n  dns_domain: example.test\nldap:\n  bind_dn: synthetic\n  bind_password: synthetic\n" + test.option
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(nil, path)
		if err == nil {
			if cfg == nil {
				t.Fatal("configuration load succeeded without a configuration")
			}
			err = cfg.Validate()
		}
		if (err == nil) != test.valid {
			t.Fatalf("TLS migration setting %q: %v", test.option, err)
		}
		if !test.valid {
			continue
		}
		if cfg == nil {
			t.Fatal("valid TLS migration returned no configuration")
		}
		if !cfg.LDAP.UseTLS || cfg.LDAPTrust() == nil {
			t.Fatal("secure default did not produce immutable trust")
		}
	}
}

func TestCacheLimitsDefaultsAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("domain:\n  dns_domain: example.test\nldap:\n  bind_dn: synthetic\n  bind_password: synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := LoadConfig(nil, path)
	if err != nil {
		t.Fatal(err)
	}
	if config.CacheLimits != (CacheLimitsConfig{
		DNSMaxEntries: 4096, DNSMaxBytes: 16 << 20,
		LDAPMaxEntries: 10000, LDAPMaxBytes: 64 << 20, LDAPMaxRecordBytes: 1 << 20,
		LDAPTTLSeconds: 300, WatchedDNLimit: 4096,
	}) {
		t.Fatalf("unexpected cache defaults: %+v", config.CacheLimits)
	}
	for _, limits := range []CacheLimitsConfig{
		{DNSMaxEntries: -1}, {DNSMaxBytes: 100}, {LDAPMaxEntries: 1000001}, {LDAPMaxBytes: 100}, {LDAPMaxRecordBytes: 100}, {LDAPTTLSeconds: 86401}, {WatchedDNLimit: -1}, {LDAPMaxBytes: 4096, LDAPMaxRecordBytes: 8192},
	} {
		config.CacheLimits = limits
		if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "cache_limits") {
			t.Fatalf("invalid limits accepted: %+v err=%v", limits, err)
		}
	}
	config.CacheLimits = CacheLimitsConfig{
		DNSMaxEntries: 32, DNSMaxBytes: 8192, LDAPMaxEntries: 64, LDAPMaxBytes: 65536,
		LDAPMaxRecordBytes: 4096, LDAPTTLSeconds: 30, WatchedDNLimit: 16,
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestImmutableSnapshotsAndRestartPolicy(t *testing.T) {
	config := &Config{SocketPath: "/tmp/pipe", ProtocolVersion: 33, Domain: DomainConfig{DNSDomain: "example.test"}, LDAP: LDAPConfig{UseTLS: true, BindDN: "synthetic", BindPassword: "synthetic"}, Kerberos: &KerberosConfig{Principal: "old"}}
	snapshot := config.Snapshot()
	if snapshot == nil || snapshot.Kerberos == nil {
		t.Fatal("snapshot lost the configuration or Kerberos policy")
	}
	snapshot.Kerberos.Principal = "new"
	if config.Kerberos.Principal != "old" {
		t.Fatal("snapshot aliases credential policy")
	}
	snapshot.Kerberos = nil
	snapshot.LDAP.BindPassword = "replacement"
	if err := config.ValidateReload(snapshot); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(next *Config) { next.SocketPath = "/tmp/other" },
		func(next *Config) { next.ProtocolVersion = 32 },
		func(next *Config) { next.ServiceLimits.MaxWorkers = 3 },
		func(next *Config) { next.CacheLimits.LDAPMaxEntries = 2 },
		func(next *Config) { next.Domain.EnableCLDAP = true },
		func(next *Config) { next.DNSCache.DNSFallback = "192.0.2.53" },
		func(next *Config) { next.HostIntegration.SSH = true },
	} {
		next := snapshot.Snapshot()
		if next == nil {
			t.Fatal("snapshot lost the configuration")
		}
		mutate(next)
		if err := config.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatalf("restart-only setting accepted: %v", err)
		}
	}
}

func TestReloadInputsAreStrictBoundedAndNonblocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, body := range []string{"unknown_option: true\n", "domain:\n  dns_domain: example.test\n---\nsecond: document\n", strings.Repeat("#", (1<<20)+1)} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(nil, path); err == nil {
			t.Fatal("unsafe config input accepted")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(nil, path); err == nil {
		t.Fatal("non-regular config accepted")
	}
	for _, override := range []string{"127.0.0.1", "localhost:88", "udp://127.0.0.1:88", "tcp://[::1]:88"} {
		cfg := &Config{LDAP: LDAPConfig{UseTLS: true}, Kerberos: &KerberosConfig{KDCOverride: override}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "bootstrap cycle") {
			t.Fatalf("recursive override accepted: %s error=%v", override, err)
		}
	}
}

func TestServiceLimitsYAMLAndValidation(t *testing.T) {
	var config Config
	if err := yaml.Unmarshal([]byte("service_limits:\n  max_connections: 7\n  max_workers: 3\n  max_bytes: 16000000\n  io_timeout: 2s\n  request_timeout: 3s\n  shutdown_timeout: 4s\n"), &config); err != nil {
		t.Fatal(err)
	}
	limits := config.ServiceLimits.WithDefaults()
	if limits.MaxConnections != 7 || limits.MaxWorkers != 3 || limits.MaxBytes != 16000000 || limits.IOTimeout != 2*time.Second || limits.RequestTimeout != 3*time.Second || limits.ShutdownTimeout != 4*time.Second {
		t.Fatalf("limits not parsed: %+v", limits)
	}
	config.ServiceLimits = netutil.Limits{MaxWorkers: -1}
	config.LDAP.UseTLS = true
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "service_limits") {
		t.Fatal("negative limits accepted", err)
	}
}

func TestLoadConfigReadErrorCauses(t *testing.T) {
	t.Parallel()
	for _, loader := range []struct {
		name string
		load func(string) (*Config, error)
	}{
		{name: "runtime", load: func(path string) (*Config, error) { return LoadConfig(nil, path) }},
		{name: "plan", load: func(path string) (*Config, error) { return LoadConfigPlan(nil, path) }},
	} {
		t.Run(loader.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "missing.yaml")
			cfg, err := loader.load(path)
			if cfg != nil || err == nil {
				t.Fatalf("missing configuration: cfg=%v error=%v", cfg, err)
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("configuration error lost its missing-file cause: %v", err)
			}
			pathError, ok := errors.AsType[*os.PathError](err)
			if !ok || pathError == nil {
				t.Fatalf("configuration error lost its filesystem cause: %v", err)
			}
			if pathError.Path != path || pathError.Op != "open" {
				t.Fatalf("wrong filesystem provenance: %+v", pathError)
			}
			if want := "failed to read config file: open regular input: " + pathError.Error(); err.Error() != want {
				t.Fatalf("configuration error text changed: got %q, want %q", err, want)
			}
		})
	}
}

func TestValidateKeytabErrorCause(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "missing.keytab")
	cfg := &Config{
		ProtocolVersion: 33,
		LDAP:            LDAPConfig{UseTLS: true},
		Domain:          DomainConfig{DNSDomain: "example.test"},
		Kerberos:        &KerberosConfig{Keytab: path, Principal: "host/server@EXAMPLE.TEST"},
	}

	if err := cfg.ValidatePlan(); err != nil {
		t.Fatalf("offline planning unexpectedly requires a keytab: %v", err)
	}
	err := cfg.Validate()
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime validation lost its missing-keytab cause: %v", err)
	}
	pathError, ok := errors.AsType[*os.PathError](err)
	if !ok || pathError == nil {
		t.Fatalf("keytab error lost its filesystem cause: %v", err)
	}
	if pathError.Path != path || !isConfigStatOperation(pathError.Op) {
		t.Fatalf("wrong keytab provenance: %+v", pathError)
	}
	if want := "keytab file not found: " + pathError.Error(); err.Error() != want {
		t.Fatalf("keytab error text changed: got %q, want %q", err, want)
	}
}

// TestLoadConfig tests loading configuration from a YAML file
func TestLoadConfig(t *testing.T) {
	tests := []struct {
		name        string
		yamlContent string
		wantErr     bool
		checkFunc   func(*testing.T, *Config)
	}{
		{
			name: "Valid complete config",
			yamlContent: "socket_path: /var/run/test/pipe\n" +
				"protocol_version: 32\n" +
				"ldap:\n" +
				"  server: ldap://dc.example.com:389\n" +
				"  bind_dn: CN=svc_account,CN=Users,DC=example,DC=com\n" +
				"  bind_password: secret123\n" +
				"  base_dn: DC=example,DC=com\n" +
				"  home_dir_base_path: /fme/users\n" +
				"  use_tls: true\n" +
				"domain:\n" +
				"  name: EXAMPLE\n" +
				"  dns_domain: example.com\n" +
				"dns_cache:\n" +
				"  dns_fallback: 203.0.113.53\n",
			wantErr: false,
			checkFunc: func(t *testing.T, c *Config) {
				if c.SocketPath != "/var/run/test/pipe" {
					t.Errorf("SocketPath = %q, want %q", c.SocketPath, "/var/run/test/pipe")
				}
				if c.ProtocolVersion != 32 {
					t.Errorf("ProtocolVersion = %d, want %d", c.ProtocolVersion, 32)
				}
				if c.LDAP.Server != "ldap://dc.example.com:389" {
					t.Errorf("LDAP.Server = %q, want %q", c.LDAP.Server, "ldap://dc.example.com:389")
				}
				if c.LDAP.BindDN != "CN=svc_account,CN=Users,DC=example,DC=com" {
					t.Errorf("LDAP.BindDN = %q", c.LDAP.BindDN)
				}
				if c.LDAP.BaseDN != "DC=example,DC=com" {
					t.Errorf("LDAP.BaseDN = %q, want %q", c.LDAP.BaseDN, "DC=example,DC=com")
				}
				if c.LDAP.HomeDirBase != "/fme/users" {
					t.Errorf("LDAP.HomeDirBase = %q, want %q", c.LDAP.HomeDirBase, "/fme/users")
				}
				if c.Domain.Name != "EXAMPLE" {
					t.Errorf("Domain.Name = %q, want %q", c.Domain.Name, "EXAMPLE")
				}
				if c.Domain.DNSDomain != "example.com" {
					t.Errorf("Domain.DNSDomain = %q, want %q", c.Domain.DNSDomain, "example.com")
				}
				if c.DNSCache.DNSFallback != "203.0.113.53" {
					t.Errorf("DNSCache.DNSFallback = %q, want %q", c.DNSCache.DNSFallback, "203.0.113.53")
				}
			},
		},
		{
			name: "Config with defaults",
			yamlContent: `
ldap:
  server: ldap://dc.test.local
  bind_dn: CN=test,DC=test,DC=local
  bind_password: pass
  base_dn: DC=test,DC=local
  use_tls: true
domain:
  name: TEST
  dns_domain: test.local
`,
			wantErr: false,
			checkFunc: func(t *testing.T, c *Config) {
				if c.SocketPath != "/run/samba/winbindd/pipe" {
					t.Errorf("SocketPath = %q, want default %q", c.SocketPath, "/run/samba/winbindd/pipe")
				}
				if c.ProtocolVersion != 33 {
					t.Errorf("ProtocolVersion = %d, want default %d", c.ProtocolVersion, 33)
				}
				if c.LDAP.HomeDirBase != "/home" {
					t.Errorf("LDAP.HomeDirBase = %q, want default %q", c.LDAP.HomeDirBase, "/home")
				}
				if !c.LDAP.UseTLS {
					t.Error("LDAP.UseTLS = false, want true")
				}
				if c.Domain.SiteRescanMins != 24*60 {
					t.Errorf("Domain.SiteRescanMins = %d, want %d", c.Domain.SiteRescanMins, 24*60)
				}
			},
		},
		{
			name: "Home dir base path normalization",
			yamlContent: `
ldap:
  server: ldap://dc.test.local
  bind_dn: CN=test,DC=test,DC=local
  bind_password: pass
  base_dn: DC=test,DC=local
  home_dir_base_path: fme/users/
domain:
  name: TEST
  dns_domain: test.local
`,
			wantErr: false,
			checkFunc: func(t *testing.T, c *Config) {
				if c.LDAP.HomeDirBase != "/fme/users" {
					t.Errorf("LDAP.HomeDirBase = %q, want %q", c.LDAP.HomeDirBase, "/fme/users")
				}
			},
		},
		{
			name:        "Invalid YAML",
			yamlContent: `invalid: yaml: content: [`,
			wantErr:     true,
		},
		{
			name:    "Non-existent file",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var configPath string

			if tt.name != "Non-existent file" {
				// Create temporary config file
				tmpDir := t.TempDir()
				configPath = filepath.Join(tmpDir, "config.yaml")
				err := os.WriteFile(configPath, []byte(tt.yamlContent), 0o600)
				if err != nil {
					t.Fatalf("Failed to create test config file: %v", err)
				}
			} else {
				configPath = "/nonexistent/path/config.yaml"
			}

			config, err := LoadConfig(nil, configPath)
			if (err != nil) != tt.wantErr {
				t.Errorf("LoadConfig() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if !tt.wantErr && tt.checkFunc != nil {
				tt.checkFunc(t, config)
			}
		})
	}
}

func TestOfflineKerberosDefaults(t *testing.T) {
	cfg, err := ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.com}\nkerberos: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Kerberos == nil {
		t.Fatal("Kerberos config is nil, want defaults applied")
	}
	if cfg.Kerberos.Keytab != "/etc/krb5.keytab" {
		t.Errorf("Kerberos.Keytab = %q, want %q", cfg.Kerberos.Keytab, "/etc/krb5.keytab")
	}
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	short := strings.ToUpper(strings.Split(strings.TrimSpace(hostname), ".")[0])
	if want := short + "$@EXAMPLE.COM"; cfg.Kerberos.Principal != want {
		t.Errorf("Kerberos.Principal = %q, want %q", cfg.Kerberos.Principal, want)
	}
}

// TestValidate tests configuration validation
func TestValidate(t *testing.T) {
	keytabPath := filepath.Join(t.TempDir(), "test.keytab")
	if err := os.WriteFile(keytabPath, nil, 0o600); err != nil {
		t.Fatalf("Failed to create temp keytab: %v", err)
	}

	tests := []struct {
		name    string
		config  *Config
		wantErr bool
		errMsg  string
	}{
		{
			name: "Valid config",
			config: &Config{
				SocketPath:      "/var/run/test/pipe",
				ProtocolVersion: 32,
				LDAP: LDAPConfig{
					Server:       "ldap://dc.example.com",
					BindDN:       "CN=svc,DC=example,DC=com",
					BindPassword: "password",
					BaseDN:       "DC=example,DC=com",
				},
				Domain: DomainConfig{
					Name:      "EXAMPLE",
					DNSDomain: "example.com",
				},
			},
			wantErr: false,
		},
		{
			name: "Missing bind credentials (no Kerberos either)",
			config: &Config{
				LDAP: LDAPConfig{
					BindPassword: "password",
				},
				Domain: DomainConfig{
					DNSDomain: "example.com",
				},
			},
			wantErr: true,
			errMsg:  "either LDAP bind credentials or Kerberos configuration is required",
		},
		{
			name: "Missing bind_password (no Kerberos either)",
			config: &Config{
				LDAP: LDAPConfig{
					BindDN: "CN=svc,DC=example,DC=com",
				},
				Domain: DomainConfig{
					DNSDomain: "example.com",
				},
			},
			wantErr: true,
			errMsg:  "either LDAP bind credentials or Kerberos configuration is required",
		},
		{
			name: "Missing dns_domain",
			config: &Config{
				LDAP: LDAPConfig{
					BindDN:       "CN=svc,DC=example,DC=com",
					BindPassword: "password",
				},
				Domain: DomainConfig{},
			},
			wantErr: true,
			errMsg:  "domain dns_domain is required",
		},
		{
			name: "Valid Kerberos config",
			config: &Config{
				SocketPath:      "/var/run/test/pipe",
				ProtocolVersion: 33,
				Domain: DomainConfig{
					Name:      "EXAMPLE",
					DNSDomain: "example.com",
				},
				Kerberos: &KerberosConfig{
					Keytab:    keytabPath,
					Principal: "host/server@EXAMPLE.COM",
				},
			},
			wantErr: false,
		},
		{
			name: "Protocol version too low",
			config: &Config{
				ProtocolVersion: 30,
				LDAP: LDAPConfig{
					BindDN:       "CN=svc,DC=example,DC=com",
					BindPassword: "password",
				},
				Domain: DomainConfig{
					DNSDomain: "example.com",
				},
			},
			wantErr: true,
			errMsg:  "protocol_version must be between 31 and 33 (got 30)",
		},
		{
			name: "Protocol version too high",
			config: &Config{
				ProtocolVersion: 34,
				LDAP: LDAPConfig{
					BindDN:       "CN=svc,DC=example,DC=com",
					BindPassword: "password",
				},
				Domain: DomainConfig{
					DNSDomain: "example.com",
				},
			},
			wantErr: true,
			errMsg:  "protocol_version must be between 31 and 33 (got 34)",
		},
		{
			name:    "Empty config",
			config:  &Config{},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.config.LDAP.UseTLS = true
			err := tt.config.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr && tt.errMsg != "" && err != nil {
				if err.Error() != tt.errMsg {
					t.Errorf("Validate() error message = %q, want %q", err.Error(), tt.errMsg)
				}
			}
		})
	}
}

// TestConfigDefaults tests that default values are set correctly
func TestConfigDefaults(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.yaml")

	yamlContent := `
ldap:
  server: ldap://dc.test.local
  bind_dn: CN=test,DC=test,DC=local
  bind_password: pass
  base_dn: DC=test,DC=local
domain:
  name: TEST
  dns_domain: test.local
`

	err := os.WriteFile(configPath, []byte(yamlContent), 0o600)
	if err != nil {
		t.Fatalf("Failed to create test config file: %v", err)
	}

	config, err := LoadConfig(nil, configPath)
	if err != nil {
		t.Fatalf("LoadConfig() failed: %v", err)
	}

	expectedSocketPath := "/run/samba/winbindd/pipe"
	if config.SocketPath != expectedSocketPath {
		t.Errorf("Default SocketPath = %q, want %q", config.SocketPath, expectedSocketPath)
	}
	if config.ProtocolVersion != 33 {
		t.Errorf("Default ProtocolVersion = %d, want %d", config.ProtocolVersion, 33)
	}
}

// TestConfigStructureFields tests that all config fields are properly accessible
func TestConfigStructureFields(t *testing.T) {
	config := &Config{
		SocketPath:      "/test/path",
		ProtocolVersion: 32,
		LDAP: LDAPConfig{
			Server:       "ldap://test",
			BindDN:       "CN=test",
			BindPassword: "pass",
			BaseDN:       "DC=test",
			UseTLS:       true,
		},
		Domain: DomainConfig{
			Name:      "TEST",
			DNSDomain: "test.local",
		},
	}

	if config.SocketPath != "/test/path" {
		t.Errorf("SocketPath = %q, want %q", config.SocketPath, "/test/path")
	}
	if config.ProtocolVersion != 32 {
		t.Errorf("ProtocolVersion = %d, want %d", config.ProtocolVersion, 32)
	}
	if config.LDAP.Server != "ldap://test" {
		t.Errorf("LDAP.Server = %q, want %q", config.LDAP.Server, "ldap://test")
	}
	if config.Domain.Name != "TEST" {
		t.Errorf("Domain.Name = %q, want %q", config.Domain.Name, "TEST")
	}
}
