//go:build linux

package adbind

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/ldap/v3"
)

func TestLinuxShippedPasswordPolicies(t *testing.T) {
	t.Parallel()
	binary := buildLinuxDaemon(t)
	for _, mode := range []string{"default", "race"} {
		t.Run(mode, func(t *testing.T) {
			modeOption := ""
			var flags []string
			if mode == "race" {
				modeOption = "mode: race, max_dcs: 3,"
				flags = append(flags, "--acknowledge-auth-race-risk")
			}
			policy := fmt.Sprintf("{auth: {%s caller_rate_per_second: 1000, account_rate_per_second: 1000}}", modeOption)
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			f := startLinuxDirectoryFixture(t, binary, policy, "", func(request *ber.Packet, identity string) []byte {
				if request.Children[1].Tag == ldap.ApplicationBindRequest {
					_, password, err := ldaptest.BindPassword(request)
					if err != nil {
						t.Error(err)
						return ldaptest.Result(request, ldap.ApplicationBindResponse, ldap.LDAPResultProtocolError)
					}
					switch string(password) {
					case "fixture-wrong":
						return ldaptest.ResultWithDiagnostic(request, ldap.ApplicationBindResponse, 49, "AcceptSecurityContext error, data 52e, v2580")
					case "fixture-disabled":
						return ldaptest.ResultWithDiagnostic(request, ldap.ApplicationBindResponse, 49, "AcceptSecurityContext error, data 533, v2580")
					case "fixture-locked":
						return ldaptest.ResultWithDiagnostic(request, ldap.ApplicationBindResponse, 49, "AcceptSecurityContext error, data 775, v2580")
					case "fixture-operational":
						return ldaptest.Result(request, ldap.ApplicationBindResponse, ldap.LDAPResultUnavailable)
					case "fixture-blocked":
						<-release
						return ldaptest.Result(request, ldap.ApplicationBindResponse, 0)
					}
				}
				return protectedFixtureResponse(request, identity)
			}, flags...)
			t.Cleanup(unblock)
			client := f.dial(t)
			f.startTLS(t, client)
			if err := client.Bind("alice@example.test", "fixture-valid"); err != nil {
				t.Fatal("shipped protected successful Bind", err)
			}
			reply, err := client.Search(ldap.NewSearchRequest("dc=example,dc=test", ldap.ScopeWholeSubtree,
				ldap.NeverDerefAliases, 0, 1, false, "(cn=*)", []string{"cn"}, nil))
			if err != nil || len(reply.Entries) != 1 || reply.Entries[0].GetAttributeValue("cn") != "user-only" {
				t.Fatal("winning user authority not wired through actual daemon", err)
			}
			if f.upstream.UserBinds.Load() != 1 || f.snapshot(t).LDAP.Auth.Attempts != 1 {
				t.Fatal("default/race one writable DC submitted or retried more than once", f.snapshot(t).LDAP)
			}
			for _, rejected := range []struct {
				password, reason string
				code             uint16
			}{
				{"fixture-wrong", "bad_password", 49},
				{"fixture-disabled", "account_disabled", 49},
				{"fixture-locked", "account_locked", 49},
			} {
				before := f.upstream.UserBinds.Load()
				if err := client.Bind("alice@example.test", rejected.password); !ldap.IsErrorWithCode(err, rejected.code) {
					t.Fatal("wrong operational/credential verdict", rejected.reason, err)
				}
				waitLinux(t, func() bool { return f.snapshot(t).LDAP.Auth.Active == 0 }, "password cleanup credits")
				stats := f.snapshot(t).LDAP.Auth
				if f.upstream.UserBinds.Load() != before+1 || rejected.reason != "" && stats.CredentialReasons[rejected.reason] != 1 {
					t.Fatal("verdict classification or one-password submission changed", stats)
				}
				if _, err := client.Search(cacheExecutableQuery("cn=Alice,dc=example,dc=test", "(objectClass=*)", "cn")); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
					t.Fatal("failed rebind retained or borrowed machine authority", err)
				}
			}
			if f.upstream.PlainOperations.Load() != 0 || f.snapshot(t).LDAP.Credentials.Entries != 0 {
				t.Fatal("plaintext password submission or default credential cache", f.snapshot(t).LDAP)
			}
			canceled := f.dial(t)
			f.startTLS(t, canceled)
			before := f.upstream.UserBinds.Load()
			result := make(chan error, 1)
			go func() { result <- canceled.Bind("alice@example.test", "fixture-blocked") }()
			waitLinux(t, func() bool { return f.upstream.UserBinds.Load() == before+1 }, "submitted pending password")
			if err := canceled.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-result; err == nil {
				t.Fatal("disconnect reported successful pending Bind")
			}
			waitLinux(t, func() bool { return f.snapshot(t).LDAP.Auth.Active == 0 }, "canceled password cleanup ownership")
			unblock()
			before = f.upstream.UserBinds.Load()
			if err := client.Bind("alice@example.test", "fixture-operational"); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
				t.Fatal("operational failure became a credential negative", err)
			}
			waitLinux(t, func() bool { return f.snapshot(t).LDAP.Auth.Active == 0 }, "operational failure cleanup")
			if f.upstream.UserBinds.Load() != before+1 {
				t.Fatal("operational password failure was retried")
			}
			f.process.stop(t, syscall.SIGTERM)
			waitLinux(t, func() bool { return f.upstream.Active.Load() == 0 }, "all password/machine channels drained")
		})
	}
	t.Run("rodc", func(t *testing.T) {
		f := startLinuxDirectoryFixture(t, binary, "{}", "", func(request *ber.Packet, identity string) []byte {
			if request.Children[1].Tag == ldap.ApplicationSearchRequest {
				base, ok := request.Children[1].Children[0].Value.(string)
				if !ok {
					return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
				}
				if strings.HasPrefix(strings.ToLower(base), "cn=ntds settings") {
					return ldaptest.Search(request, ldap.NewEntry(base, map[string][]string{
						"msDS-isRODC": {"TRUE"}, "objectGUID": {strings.Repeat("r", 16)},
					}))
				}
			}
			return protectedFixtureResponse(request, identity)
		})
		client := f.dial(t)
		f.startTLS(t, client)
		if err := client.Bind("alice@example.test", "fixture-valid"); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
			t.Fatal("RODC was eligible for password submission", err)
		}
		if f.upstream.UserBinds.Load() != 0 || f.snapshot(t).LDAP.Auth.Attempts != 0 || f.snapshot(t).LDAP.Auth.Excluded == 0 {
			t.Fatal("excluded RODC received a password", f.snapshot(t).LDAP)
		}
		f.process.stop(t, syscall.SIGTERM)
	})
	t.Run("identity-alias-rate", func(t *testing.T) {
		f := startLinuxDirectoryFixture(t, binary, "{auth: {caller_rate_per_second: 1000, account_rate_per_second: 1}}", "", protectedFixtureResponse)
		client := f.dial(t)
		f.startTLS(t, client)
		if err := client.Bind("alice@example.test", "fixture-valid"); err != nil {
			t.Fatal(err)
		}
		if err := client.Bind("cn=Alice,dc=example,dc=test", "fixture-valid"); !ldap.IsErrorWithCode(err, ldap.LDAPResultBusy) {
			t.Fatal("DN alias bypassed canonical identity rate admission", err)
		}
		if f.upstream.UserBinds.Load() != 1 || f.snapshot(t).LDAP.Auth.Rejected == 0 {
			t.Fatal("alias rejection submitted a second password")
		}
		f.process.stop(t, syscall.SIGTERM)
	})
	t.Run("sealed-machine-TLS-user-refusal", func(t *testing.T) {
		f := startLinuxDirectoryFixture(t, binary,
			"{machine_protection: gss_seal, auth: {caller_rate_per_second: 1000, account_rate_per_second: 1000}}", "", protectedFixtureResponse)
		wrong := ldaptest.Start(nil, t, "127.0.0.1", func(*ber.Packet) []byte { return nil })
		if err := os.WriteFile(filepath.Join(filepath.Dir(f.path), "ca.pem"), wrong.CAPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		f.replace(t, "caller_rate_per_second: 1000", "caller_rate_per_second: 999")
		client := f.dial(t)
		f.startTLS(t, client)
		if err := client.Bind("alice@example.test", "fixture-valid"); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
			t.Fatal("untrusted password channel succeeded or became a credential negative", err)
		}
		if f.upstream.UserBinds.Load() != 0 || f.upstream.PlainOperations.Load() != 0 {
			t.Fatal("TLS rejection submitted a password or borrowed machine sealing")
		}
		f.process.stop(t, syscall.SIGTERM)
	})
}
