//go:build linux

package join

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestNativeRootJoinOperationFaultsThroughAdministrativeWire(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires native root private-artifact qualification; synthetic AD peer only")
	}
	for _, fault := range []string{
		"none", "create_attempted", "created", "attributes_attempted", "attributes_confirmed",
		"password_attempted", "password_confirmed", "verifying_tgt", "tgt", "verifying_identity", "identity",
		"stage_candidate.identity.json", "write_keytab", "keytab_published", "write_krb5_conf", "krb5_conf_published",
		"write_identity", "identity_published", "remove_pending",
	} {
		t.Run(fault, func(t *testing.T) {
			var mu sync.Mutex
			var entry *ldap.Entry
			var passwords atomic.Int32
			var transaction *joinTransaction
			server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
				mu.Lock()
				defer mu.Unlock()
				op := packet.Children[1]
				// These are LDAP application opcodes, not universal BER tags.
				switch uint64(op.Tag) {
				case ldap.ApplicationBindRequest:
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
				case ldap.ApplicationSearchRequest:
					base, ok := op.Children[0].Value.(string)
					if !ok {
						t.Error("LDAP search base is not a string")
						return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
					}
					if base == "" {
						return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{
							"defaultNamingContext":       {"DC=example,DC=com"},
							"configurationNamingContext": {"CN=Configuration,DC=example,DC=com"},
							"dsServiceName":              {"CN=NTDS Settings,CN=Configuration,DC=example,DC=com"},
						}))
					}
					if strings.HasPrefix(base, "CN=NTDS Settings") {
						return ldaptest.Search(packet, ldap.NewEntry(base, map[string][]string{
							"objectGUID": {strings.Repeat("n", 16)}, "msDS-isRODC": {"FALSE"},
						}))
					}
					if strings.Contains(base, "CN=Partitions") {
						return ldaptest.Search(packet, ldap.NewEntry(base, map[string][]string{"nETBIOSName": {"EXAMPLE"}}))
					}
					filter := op.Children[6]
					if len(filter.Children) > 0 && filter.Children[0].Value == "servicePrincipalName" {
						return ldaptest.Search(packet)
					}
					if entry == nil {
						return ldaptest.Search(packet)
					}
					return ldaptest.Search(packet, entry)
				case ldap.ApplicationAddRequest:
					dn, ok := op.Children[0].Value.(string)
					if !ok {
						t.Error("LDAP add DN is not a string")
						return ldaptest.Result(packet, ldap.ApplicationAddResponse, ldap.LDAPResultProtocolError)
					}
					values := make(map[string][]string)
					original := testComputerEntry()
					values["objectSid"], values["objectGUID"] = original.GetAttributeValues("objectSid"), original.GetAttributeValues("objectGUID")
					values["msDS-KeyVersionNumber"] = []string{"263"}
					for _, attribute := range op.Children[1].Children {
						name, ok := attribute.Children[0].Value.(string)
						if !ok {
							t.Error("LDAP add attribute name is not a string")
							return ldaptest.Result(packet, ldap.ApplicationAddResponse, ldap.LDAPResultProtocolError)
						}
						for _, value := range attribute.Children[1].Children {
							text, ok := value.Value.(string)
							if !ok {
								t.Error("LDAP add attribute value is not a string")
								return ldaptest.Result(packet, ldap.ApplicationAddResponse, ldap.LDAPResultProtocolError)
							}
							values[name] = append(values[name], text)
						}
					}
					entry = ldap.NewEntry(dn, values)
					return ldaptest.Result(packet, ldap.ApplicationAddResponse, 0)
				case ldap.ApplicationModifyRequest:
					for _, change := range op.Children[1].Children {
						attribute := change.Children[1]
						if attribute.Children[0].Value == "unicodePwd" {
							passwords.Add(1)
							if transaction == nil {
								t.Error("real operation had no transaction owner")
								continue
							}
							body, err := os.ReadFile(filepath.Join(transaction.dir, "journal.json"))
							if err != nil || !strings.Contains(string(body), `"stage": "password_attempted"`) {
								t.Error("real operation submitted before durable password intent")
							}
							if _, err := os.Stat(filepath.Join(transaction.dir, "candidate.keytab")); err != nil {
								t.Error("real password submission lost recoverable candidate")
							}
						}
					}
					return ldaptest.Result(packet, ldap.ApplicationModifyResponse, 0)
				}
				return nil
			})
			dir := t.TempDir()
			ca := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(ca, server.CAPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			snapshot := func() *ldap.Entry {
				mu.Lock()
				defer mu.Unlock()
				return entry
			}
			injected := errors.New("injected administrative and machine fixture secret")
			dependencies := joinOperationDependencies{
				discover: func(context.Context, string) error { return nil },
				conf:     func(string) (string, error) { return "[libdefaults]\n default_realm = EXAMPLE.COM\n", nil },
				tgt: func(_ context.Context, _ *resolvedOptions, candidate, _ string) error {
					if fault == "tgt" {
						return injected
					}
					kt, err := loadExistingKeytab(candidate)
					if err != nil || len(kt.Entries) == 0 || kt.Entries[0].KVNO != 263 {
						t.Error("verification did not use actual readback KVNO")
					}
					return err
				},
				identity: func(context.Context, *resolvedOptions, string, string, string, string) (*ldap.Entry, error) {
					if fault == "identity" {
						return nil, injected
					}
					return snapshot(), nil
				},
				transaction: func(ctx context.Context, operation, principal, keytabPath, confPath string) (*joinTransaction, error) {
					tx, err := beginJoinTransaction(ctx, operation, principal, keytabPath, confPath)
					if err == nil {
						mu.Lock()
						transaction = tx
						mu.Unlock()
						tx.hook = func(event string) error {
							if event == fault {
								return errors.New("injected durable store failure")
							}
							return nil
						}
					}
					return tx, err
				},
			}
			result, err := runJoinOperation(t.Context(), nil, Options{
				Domain: "example.com", ComputerName: "host1", AdminUser: "admin", AdminPassword: "fixture admin",
				ComputerPassword: "fixture machine secret", LDAPServer: server.URL, TLSCAPath: ca,
				KeytabPath: filepath.Join(dir, "machine.keytab"), Krb5ConfPath: filepath.Join(dir, "krb5.conf"),
			}, dependencies)
			if fault == "none" {
				if err != nil || result == nil || result.KVNO != 263 || passwords.Load() != 1 {
					t.Fatal("actual shared operation did not complete", err)
				}
				kt := keytab.New()
				body, readErr := os.ReadFile(result.KeytabPath)
				if readErr != nil || kt.Unmarshal(body) != nil {
					t.Fatal("completed operation published invalid keytab", readErr)
				}
				return
			}
			if result != nil || err == nil || strings.Contains(err.Error(), "fixture secret") {
				t.Fatal("real operation reported false success or leaked secret", err)
			}
			mutated := fault != "create_attempted"
			if errors.Is(err, ErrRecoveryRequired) != mutated {
				t.Fatal("real operation lost partial AD stage classification", fault, err)
			}
			if mutated {
				if _, err := os.Stat(filepath.Join(transaction.dir, "candidate.keytab")); err != nil {
					t.Fatal("real operation deleted recoverable credentials", err)
				}
			}
		})
	}
}
