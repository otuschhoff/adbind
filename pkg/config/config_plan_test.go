package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestConfigPlanDefaultsAndInputOwnership(t *testing.T) {
	for _, parser := range []struct {
		name  string
		parse func([]byte) (*Config, error)
	}{
		{name: "plan", parse: func(data []byte) (*Config, error) { return ParseConfigPlan(nil, data) }},
		{name: "offline", parse: func(data []byte) (*Config, error) { return ParseOfflineConfigPlan(nil, data) }},
		{name: "runtime", parse: func(data []byte) (*Config, error) { return ParseRuntimeConfigPlan(nil, data) }},
	} {
		t.Run(parser.name, func(t *testing.T) {
			body := []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: EXAMPLE.TEST.}\n")
			before := bytes.Clone(body)
			got, err := parser.parse(body)
			if err != nil {
				t.Fatal(err)
			}
			want := &Config{
				Runtime: RuntimeConfig{Profile: WindowsProxyProfile}, ProtocolVersion: 33,
				LDAP: LDAPConfig{UseTLS: true, BaseDN: "DC=example,DC=test", PageSize: 1000},
				Domain: DomainConfig{
					DNSDomain: "example.test", Name: "EXAMPLE", NameAuto: true,
					TrustDomainRescanMins: 60, DCRescanMins: 60, SiteRescanMins: 1440,
				},
				DNSCache: DNSCacheConfig{NegativeTTLMins: 60, DNSFallbackWaitMS: 20},
				CacheLimits: CacheLimitsConfig{
					DNSMaxEntries: 4096, DNSMaxBytes: 16 << 20,
					LDAPMaxEntries: 10000, LDAPMaxBytes: 64 << 20, LDAPMaxRecordBytes: 1 << 20,
					LDAPTTLSeconds: 300, WatchedDNLimit: 4096,
				},
				Kerberos: &KerberosConfig{CredentialBackend: "keytab"}, ldapPageSizeDefaulted: true,
			}
			if !reflect.DeepEqual(got, want) || !bytes.Equal(body, before) {
				t.Fatal("planning changed defaults, optional shape, provenance or caller-owned input")
			}
		})
	}
}

func TestConfigPlanExactInputBoundsAndErrors(t *testing.T) {
	valid := "runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\n"
	atLimit := []byte(valid + "#" + strings.Repeat("x", (1<<20)-len(valid)-2) + "\n")
	if len(atLimit) != 1<<20 {
		t.Fatal("boundary fixture is not exactly one MiB")
	}
	for _, parser := range []struct {
		name  string
		parse func([]byte) (*Config, error)
	}{
		{name: "plan", parse: func(data []byte) (*Config, error) { return ParseConfigPlan(nil, data) }},
		{name: "offline", parse: func(data []byte) (*Config, error) { return ParseOfflineConfigPlan(nil, data) }},
		{name: "runtime", parse: func(data []byte) (*Config, error) { return ParseRuntimeConfigPlan(nil, data) }},
	} {
		t.Run(parser.name, func(t *testing.T) {
			for _, test := range []struct {
				name, want string
				body       []byte
			}{
				{name: "empty", want: "configuration snapshot must be nonempty and at most 1 MiB"},
				{name: "one-MiB", body: atLimit},
				{
					name: "one-byte-over", body: append(bytes.Clone(atLimit), '\n'),
					want: "configuration snapshot must be nonempty and at most 1 MiB",
				},
				{
					name: "malformed", body: []byte("ldap: ["),
					want: "failed to parse config file: invalid YAML or unknown fields",
				},
				{
					name: "unknown-secret-field", body: []byte(valid + "never-echo-this: secret\n"),
					want: "failed to parse config file: invalid YAML or unknown fields",
				},
				{
					name: "second-document", body: []byte(valid + "---\n{}\n"),
					want: "config file must contain one YAML document",
				},
				{
					name: "malformed-second-document", body: []byte(valid + "---\n["),
					want: "config file must contain one YAML document",
				},
				{
					name: "empty-second-document", body: []byte(valid + "---\n"),
					want: "config file must contain one YAML document",
				},
			} {
				t.Run(test.name, func(t *testing.T) {
					before := bytes.Clone(test.body)
					cfg, err := parser.parse(test.body)
					if test.want == "" {
						if err != nil || cfg == nil {
							t.Fatal("exact-boundary configuration rejected", err)
						}
					} else if err == nil || cfg != nil || err.Error() != test.want {
						t.Fatalf("wrong planning rejection: config=%v error=%v want=%q", cfg != nil, err, test.want)
					}
					if !bytes.Equal(test.body, before) {
						t.Fatal("parser modified caller-owned input")
					}
				})
			}
		})
	}
}

func TestConfigValidationStageOrderAndTrustEffects(t *testing.T) {
	for _, test := range []struct {
		name, want string
		change     func(*Config)
		cached     bool
		trust      bool
	}{
		{name: "valid", trust: true},
		{name: "cached-valid", cached: true, trust: true},
		{
			name:   "profile-before-revocation",
			change: func(c *Config) { c.Runtime.Profile = "invalid"; c.LDAP.TLSRevocation = "invalid" },
			want:   "runtime.profile must be linux_winbind or windows_proxy; Linux enables LDAP with listeners.ldap.enabled",
		},
		{
			name: "backend-before-revocation",
			change: func(c *Config) {
				c.Kerberos = &KerberosConfig{CredentialBackend: "invalid"}
				c.LDAP.TLSRevocation = "invalid"
			},
			want: "validate profile credential policy: kerberos.credential_backend must be keytab or sspi",
		},
		{
			name:   "revocation-before-trust",
			change: func(c *Config) { c.LDAP.TLSRevocation = "invalid"; c.LDAP.TLSCAFile = "missing" },
			want:   "ldap.tls_revocation must be none or strict",
		},
		{
			name: "cached-trust-before-page", cached: true, trust: true,
			change: func(c *Config) { c.LDAP.TLSCAFile = "different"; c.LDAP.PageSize = -1 },
			want:   "LDAP trust snapshot does not match configuration policy",
		},
		{
			name: "runtime-policy-before-keytab", trust: true,
			change: func(c *Config) { c.Runtime.Profile = WindowsProxyProfile; c.LDAP.PageSize = -1 },
			want:   "windows_proxy machine queries require a keytab, not LDAP bind credentials",
		},
		{
			name: "runtime-keytab-before-page", trust: true,
			change: func(c *Config) {
				c.Runtime.Profile = WindowsProxyProfile
				c.LDAP.BindDN, c.LDAP.BindPassword = "", ""
				c.LDAP.PageSize = -1
			},
			want: "windows_proxy runtime validation requires a provisioned keytab path",
		},
		{
			name: "page-before-bootstrap", trust: true,
			change: func(c *Config) { c.LDAP.PageSize = -1; c.Kerberos = &KerberosConfig{KDCOverride: "localhost"} },
			want:   "ldap.page_size must be between 1 and 10000; zero selects the default",
		},
		{
			name: "bootstrap-before-cache", trust: true,
			change: func(c *Config) {
				c.Kerberos = &KerberosConfig{KrbtgtKDCOverride: "tcp://[::1]:88"}
				c.CacheLimits.WatchedDNLimit = -1
			},
			want: "the Kerberos override cannot target the daemon localhost:88 proxy: bootstrap cycle",
		},
		{
			name: "cache-before-service", trust: true,
			change: func(c *Config) { c.CacheLimits.WatchedDNLimit = -1; c.ServiceLimits.MaxWorkers = -1 },
			want:   "cache_limits values must be non-negative; zero selects defaults",
		},
		{
			name: "service-before-domain", trust: true,
			change: func(c *Config) { c.ServiceLimits.MaxWorkers = -1; c.Domain.DNSDomain = "" },
			want:   "service_limits values must be non-negative; zero selects defaults",
		},
		{
			name: "domain-before-auth", trust: true,
			change: func(c *Config) { c.Domain.DNSDomain = ""; c.LDAP.BindPassword = "" },
			want:   "domain dns_domain is required",
		},
		{
			name: "auth-before-protocol", trust: true,
			change: func(c *Config) { c.LDAP.BindPassword = ""; c.ProtocolVersion = 30 },
			want:   "either LDAP bind credentials or Kerberos configuration is required",
		},
		{
			name: "protocol-last", trust: true,
			change: func(c *Config) { c.ProtocolVersion = 34 },
			want:   "protocol_version must be between 31 and 33 (got 34)",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{
				ProtocolVersion: 33, Domain: DomainConfig{DNSDomain: "example.test"},
				LDAP: LDAPConfig{UseTLS: true, BindDN: "fixture", BindPassword: "fixture"},
			}
			if test.cached {
				trust, err := ldaptransport.NewTrust(nil, ldaptransport.Policy{})
				if err != nil {
					t.Fatal(err)
				}
				cfg.ldapTrust = trust
			}
			if test.change != nil {
				test.change(cfg)
			}
			before := snapshotForTest(t, cfg)
			err := cfg.Validate()
			if test.want == "" {
				if err != nil {
					t.Fatal("valid configuration rejected", err)
				}
			} else if err == nil || err.Error() != test.want {
				t.Fatalf("first error=%v want=%q", err, test.want)
			}
			if (cfg.LDAPTrust() != nil) != test.trust || test.cached && cfg.LDAPTrust() != before.LDAPTrust() {
				t.Fatal("validation changed cached-trust installation timing or ownership")
			}
			before.ldapTrust = cfg.ldapTrust
			if !reflect.DeepEqual(cfg, before) {
				t.Fatal("validation mutated policy rather than only caching runtime trust")
			}
		})
	}
}

func isConfigStatOperation(op string) bool {
	return op == "stat" || op == "GetFileAttributesEx"
}

func TestConfigValidationFileAndBackendCauses(t *testing.T) {
	for _, target := range []string{"ca", "keytab"} {
		t.Run(target, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "missing")
			cfg := &Config{
				ProtocolVersion: 30, Domain: DomainConfig{DNSDomain: "example.test"},
				LDAP: LDAPConfig{UseTLS: true, BindDN: "fixture", BindPassword: "fixture"},
			}
			op := "open"
			if target == "ca" {
				cfg.LDAP.TLSCAFile = path
				cfg.LDAP.PageSize = -1
			} else {
				op = "stat"
				cfg.Kerberos = &KerberosConfig{Keytab: path, Principal: "FIXTURE$@EXAMPLE.TEST"}
			}
			err := cfg.Validate()
			cause, ok := errors.AsType[*os.PathError](err)
			if !errors.Is(err, os.ErrNotExist) || !ok || cause.Path != path {
				t.Fatalf("lost first filesystem failure or provenance: %v", err)
			}
			if cause.Op != op && (op != "stat" || !isConfigStatOperation(cause.Op)) {
				t.Fatalf("wrong filesystem operation: %v", err)
			}
			if (cfg.LDAPTrust() != nil) != (target == "keytab") {
				t.Fatal("wrong trust state after filesystem rejection")
			}
		})
	}
	t.Run("backend-before-revocation", func(t *testing.T) {
		cfg := &Config{
			Runtime:  RuntimeConfig{Profile: WindowsProxyProfile},
			LDAP:     LDAPConfig{UseTLS: true, TLSRevocation: "invalid"},
			Kerberos: &KerberosConfig{CredentialBackend: "sspi"},
		}
		if err := cfg.Validate(); !errors.Is(err, credentialbackend.ErrUnavailable) || cfg.LDAPTrust() != nil {
			t.Fatal("backend availability lost its sentinel or precedence", err)
		}
	})
	t.Run("host-before-cache", func(t *testing.T) {
		cfg := &Config{
			ProtocolVersion: 33, Domain: DomainConfig{DNSDomain: "example.test"},
			LDAP: LDAPConfig{UseTLS: true, BindDN: "fixture", BindPassword: "fixture"},
		}
		cfg.HostIntegration.SSH, cfg.HostIntegration.StateDir = true, "relative"
		cfg.CacheLimits.WatchedDNLimit = -1
		want := cfg.HostIntegration.Validate()
		if want == nil {
			t.Fatal("invalid host fixture accepted")
		}
		err := cfg.Validate()
		cause := errors.Unwrap(err)
		if cause == nil || cause.Error() != want.Error() || err.Error() != "host_integration: "+want.Error() ||
			cfg.LDAPTrust() == nil {
			t.Fatal("host policy lost precedence over cache limits or trust timing", err)
		}
	})
	t.Run("plan-skips-files-and-trust-match", func(t *testing.T) {
		trust, err := ldaptransport.NewTrust(nil, ldaptransport.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "missing")
		cfg := &Config{
			ProtocolVersion: 33, Domain: DomainConfig{DNSDomain: "example.test"},
			LDAP:     LDAPConfig{UseTLS: true, TLSCAFile: path},
			Kerberos: &KerberosConfig{Keytab: path, Principal: "FIXTURE$@EXAMPLE.TEST"},
		}
		for _, name := range []string{"uncached", "cached"} {
			t.Run(name, func(t *testing.T) {
				candidate := snapshotForTest(t, cfg)
				if name == "cached" {
					candidate.ldapTrust = trust
				}
				before := snapshotForTest(t, candidate)
				if validateErr := candidate.ValidatePlan(); validateErr != nil || !reflect.DeepEqual(candidate, before) {
					t.Fatal("offline validation read credentials/trust or mutated the candidate", validateErr)
				}
			})
		}
	})
	for _, validator := range []struct {
		name     string
		validate func(*Config) error
	}{
		{name: "nil-plan", validate: (*Config).ValidatePlan},
		{name: "nil-runtime", validate: (*Config).Validate},
	} {
		t.Run(validator.name, func(t *testing.T) {
			if err := validator.validate(nil); err == nil || err.Error() != "configuration is required" {
				t.Fatal("nil admission changed", err)
			}
		})
	}
}

func TestConfigLegacyPlanningAdmissionStages(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("legacy Linux profile is rejected by the Windows host gate")
	}
	for _, parser := range []struct {
		name      string
		parse     func([]byte) (*Config, error)
		parseOnly bool
	}{
		{name: "plan", parse: func(data []byte) (*Config, error) { return ParseConfigPlan(nil, data) }, parseOnly: true},
		{name: "offline", parse: func(data []byte) (*Config, error) { return ParseOfflineConfigPlan(nil, data) }},
		{name: "runtime", parse: func(data []byte) (*Config, error) { return ParseRuntimeConfigPlan(nil, data) }},
	} {
		t.Run(parser.name, func(t *testing.T) {
			for _, test := range []struct {
				name, page string
				want       int
				reject     bool
			}{
				{name: "below-minimum", page: "-1", want: -1, reject: true},
				{name: "default", page: "0", want: 1000},
				{name: "minimum", page: "1", want: 1},
				{name: "maximum", page: "10000", want: 10000},
				{name: "above-maximum", page: "10001", want: 10001, reject: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					body := "domain: {dns_domain: example.test}\nldap: {bind_dn: fixture, bind_password: fixture, page_size: " + test.page + "}\n"
					cfg, err := parser.parse([]byte(body))
					want := "ldap.page_size must be between 1 and 10000; zero selects the default"
					if !parser.parseOnly && test.reject {
						if err == nil || cfg != nil || err.Error() != want {
							t.Fatal("validating parser lost page rejection", err)
						}
						return
					}
					if err != nil || cfg == nil {
						t.Fatal("legacy parsing stage changed admission", err)
					}
					if cfg.LDAP.PageSize != test.want || cfg.ldapPageSizeDefaulted != (test.page == "0") ||
						cfg.Kerberos != nil || cfg.LDAPTrust() != nil {
						t.Fatal("legacy parsing changed defaults, provenance or credential/trust side effects")
					}
					validationErr := cfg.ValidatePlan()
					if test.reject {
						if validationErr == nil || validationErr.Error() != want {
							t.Fatal("deferred legacy validation changed", validationErr)
						}
					} else if validationErr != nil {
						t.Fatal("valid page boundary rejected", validationErr)
					}
				})
			}
		})
	}
}

func TestConfigValidationBootstrapBoundaries(t *testing.T) {
	for _, field := range []string{"kdc", "krbtgt"} {
		t.Run(field, func(t *testing.T) {
			for _, test := range []struct {
				name, raw string
				blocked   bool
			}{
				{name: "omitted"},
				{name: "remote", raw: "dc.example.test:88"},
				{name: "localhost-default", raw: "localhost", blocked: true},
				{name: "localhost-normalized", raw: "tcp://LOCALHOST.:88", blocked: true},
				{name: "loopback-v4", raw: "udp://127.42.0.1:88", blocked: true},
				{name: "loopback-v6", raw: "[::1]", blocked: true},
				{name: "mapped-loopback", raw: "tcp://[::ffff:127.0.0.1]:88", blocked: true},
				{name: "non-proxy-port", raw: "tcp://localhost:1088"},
				{name: "malformed-before-cache", raw: "udp://["},
			} {
				t.Run(test.name, func(t *testing.T) {
					cfg := &Config{
						ProtocolVersion: 33, Domain: DomainConfig{DNSDomain: "example.test"},
						LDAP:     LDAPConfig{UseTLS: true, BindDN: "fixture", BindPassword: "fixture"},
						Kerberos: &KerberosConfig{},
					}

					if field == "kdc" {
						cfg.Kerberos.KDCOverride = test.raw
					} else {
						cfg.Kerberos.KrbtgtKDCOverride = test.raw
					}
					want := ""
					if test.blocked {
						want = "the Kerberos override cannot target the daemon localhost:88 proxy: bootstrap cycle"
					}
					if test.name == "malformed-before-cache" {
						cfg.CacheLimits.WatchedDNLimit = -1
						want = "cache_limits values must be non-negative; zero selects defaults"
					}
					err := cfg.ValidatePlan()
					if want == "" {
						if err != nil {
							t.Fatal("non-proxy routing rejected", err)
						}
					} else if err == nil || err.Error() != want {
						t.Fatalf("bootstrap guard error=%v want=%q", err, want)
					}
					if cfg.LDAPTrust() != nil {
						t.Fatal("planning populated runtime trust")
					}
				})
			}
		})
	}
}

func TestPlanYAMLDepthAndOddMappingSafety(t *testing.T) {
	// Construct a deeply nested YAML node beyond maxYAMLDepth and verify both
	// alias/merge detection and plan traversal reject it without stack overflow.
	root := &yaml.Node{Kind: yaml.MappingNode}
	curr := root
	for range maxYAMLDepth + 5 {
		next := &yaml.Node{Kind: yaml.MappingNode}
		curr.Content = append(curr.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "nested"}, next)
		curr = next
	}
	if !containsYAMLAliasOrMerge(root, 0) {
		t.Fatal("containsYAMLAliasOrMerge did not enforce maxYAMLDepth")
	}
	if err := visitPlanYAML(root, "runtime", 0); err == nil {
		t.Fatal("visitPlanYAML did not reject depth beyond maxYAMLDepth")
	}

	// Odd-length mapping node content must not panic.
	odd := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "dangling"}}}
	if yamlMappingHasKey(odd, "dangling") {
		t.Fatal("yamlMappingHasKey matched dangling key without value")
	}
	if err := validateYAMLBackend(odd); err != nil {
		t.Fatalf("validateYAMLBackend(odd) = %v", err)
	}
	if err := visitPlanYAMLMapping(odd, "runtime", 0); err != nil {
		t.Fatalf("visitPlanYAMLMapping(odd) = %v", err)
	}
}
