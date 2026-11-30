//go:build !windows

package config

import (
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestEffectiveLinuxSettingsValidationOrder(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"profile before proxy", func(c *Config) {
			c.Runtime.Profile = WindowsProxyProfile
			c.Domain.DNSDomain = "bad..domain"
		}, "runtime.profile must be linux_winbind for Linux settings (the Linux default)"},
		{"proxy before query policy", func(c *Config) {
			c.Domain.DNSDomain = "bad..domain"
			c.IdentityQueries = &IdentityQueriesConfig{InfoPipe: QueryInfoPipeConfig{Enabled: true}}
		}, "domain.dns_domain has an invalid DNS label"},
		{"query endpoint before ldap", func(c *Config) {
			c.SocketPath = "relative"
			c.LDAP.Server = "not an endpoint"
		}, `identity_queries endpoint "winbind-legacy": unix socket requires a clean absolute path of at most 107 bytes`},
		{"optional query before ldap and kdc", func(c *Config) {
			c.IdentityQueries = &IdentityQueriesConfig{InfoPipe: QueryInfoPipeConfig{Enabled: true}}
			c.LDAP.Server = "not an endpoint"
		}, "identity_queries.infopipe requires an exact frozen profile"},
		{"kdc before krbtgt kdc", func(*Config) {}, "kerberos.kdc_override: port must be 1-65535"},
		{"krbtgt kdc still validated", func(c *Config) {
			c.Kerberos.KDCOverride = "dc.example.test:88"
		}, "kerberos.krbtgt_kdc_override: port must be 1-65535"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				SocketPath: "/run/adbind/winbind",
				Domain:     DomainConfig{DNSDomain: "example.test"},
				LDAP:       LDAPConfig{UseTLS: true},
				Kerberos: &KerberosConfig{
					KDCOverride: "dc.example.test:0", KrbtgtKDCOverride: "dc.example.test:65536",
				},
			}
			tt.mutate(cfg)
			got, err := cfg.EffectiveLinuxSettings()
			if err == nil || err.Error() != tt.want || !reflect.DeepEqual(got, LinuxSettings{}) {
				t.Fatalf("EffectiveLinuxSettings() = (%+v, %v), want zero settings and %q", got, err, tt.want)
			}
		})
	}
}

func TestEffectiveLinuxSettingsPreservesLDAPErrorCause(t *testing.T) {
	cfg := &Config{
		SocketPath: "/run/adbind/winbind",
		Domain:     DomainConfig{DNSDomain: "example.test"},
		LDAP:       LDAPConfig{UseTLS: true, Server: "ldap://["},
		Kerberos:   &KerberosConfig{KDCOverride: "dc.example.test:0"},
	}
	_, want := ldaptransport.Endpoint(cfg.LDAP.Server)
	if want == nil {
		t.Fatal("expected endpoint fixture to fail")
	}
	got, err := cfg.EffectiveLinuxSettings()
	if err == nil || err.Error() != "ldap.server: "+want.Error() || !reflect.DeepEqual(got, LinuxSettings{}) {
		t.Fatalf("EffectiveLinuxSettings() = (%+v, %v), want zero settings and the LDAP endpoint error", got, err)
	}
	if cause := errors.Unwrap(err); cause == nil || cause.Error() != want.Error() || reflect.TypeOf(cause) != reflect.TypeOf(want) {
		t.Fatalf("LDAP endpoint cause = %T %v, want %T %v", cause, cause, want, want)
	}
}

func TestEffectiveLinuxSettingsOptionalSSH(t *testing.T) {
	tests := []struct {
		name         string
		users, hosts bool
	}{
		{name: "disabled"},
		{name: "users only", users: true},
		{name: "hosts only", hosts: true},
		{name: "both", users: true, hosts: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ssh := QuerySSHConfig{
				Users: QueryDatabaseConfig{Enabled: tt.users, Schema: "openssh-lpk-ad", BaseDN: "OU=Users,DC=example,DC=test"},
				Hosts: QueryDatabaseConfig{Enabled: tt.hosts, Schema: "openssh-lpk-ad", BaseDN: "OU=Hosts,DC=example,DC=test"},
			}
			cfg := &Config{
				SocketPath: "/run/adbind/winbind",
				Domain:     DomainConfig{DNSDomain: "example.test"},
				LDAP: LDAPConfig{
					Server: "ldaps://dc.example.test", UseTLS: true, TLSCAFile: "/unused/ca.pem", PageSize: 123,
				},
				Kerberos: &KerberosConfig{
					ServiceSPN: "ldap/dc.example.test", KDCOverride: "tcp://dc.example.test:88",
				},
				IdentityQueries: &IdentityQueriesConfig{SSH: ssh},
			}
			got, err := cfg.EffectiveLinuxSettings()
			if err != nil {
				t.Fatal(err)
			}
			wantLDAP := LinuxLDAPSettings{
				Server: "ldaps://dc.example.test", UseTLS: true, TLSCAFile: "/unused/ca.pem",
				PageSize: 123, Protection: "tls", TLSRevocation: "none",
			}
			wantKerberos := LinuxKerberosSettings{ServiceSPN: "ldap/dc.example.test", KDCOverride: "tcp://dc.example.test:88"}
			if got.LDAP != wantLDAP || got.Kerberos != wantKerberos {
				t.Fatalf("LDAP/Kerberos = (%+v, %+v), want (%+v, %+v)", got.LDAP, got.Kerberos, wantLDAP, wantKerberos)
			}
			if got.AutomountSync != nil || got.QueryAutomount != nil || got.QuerySudo != nil ||
				got.QuerySubIDs != nil || got.QueryCertificates != nil || got.QueryWINS != nil || got.InfoPipe != nil {
				t.Fatal("omitted optional policies must remain nil")
			}
			if !tt.users && !tt.hosts {
				if got.QuerySSH != nil {
					t.Fatal("disabled SSH policy must remain nil")
				}
				return
			}
			if got.QuerySSH == nil || *got.QuerySSH != ssh {
				t.Fatalf("QuerySSH = %+v, want %+v", got.QuerySSH, ssh)
			}
			got.QuerySSH.Users.BaseDN = "changed"
			if cfg.IdentityQueries.SSH != ssh {
				t.Fatal("editing returned SSH policy changed the input")
			}
		})
	}
}
