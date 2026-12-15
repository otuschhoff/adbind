package join

import (
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/ldap/v3"
)

func TestAdminVerifiedTLSWritableMetadataAndNoSecretDowngrade(t *testing.T) {
	for _, kind := range []string{"writable", "RODC", "unknown", "wrongDomain", "ambiguous", "wrongCA", "wrongSAN"} {
		t.Run(kind, func(t *testing.T) {
			var submissions atomic.Int32
			server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
				op := packet.Children[1]
				// These are LDAP application opcodes, not universal BER tags.
				switch uint64(op.Tag) {
				case ldap.ApplicationBindRequest:
					_, password, err := ldaptest.BindPassword(packet)
					if err != nil || string(password) != " \tfixture admin password \t " {
						t.Error("administrative password bytes were not preserved")
					}
					submissions.Add(1)
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
				case ldap.ApplicationSearchRequest:
					base, ok := op.Children[0].Value.(string)
					if !ok {
						t.Error("LDAP search base is not a string")
						return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
					}
					switch {
					case base == "":
						naming := "DC=example,DC=com"
						if kind == "wrongDomain" {
							naming = "DC=foreign,DC=com"
						}
						entry := ldap.NewEntry("", map[string][]string{
							"defaultNamingContext": {naming}, "configurationNamingContext": {"CN=Configuration,DC=example,DC=com"},
							"dsServiceName": {"CN=NTDS Settings,CN=DC,CN=Configuration,DC=example,DC=com"},
						})
						if kind == "ambiguous" {
							return ldaptest.Search(packet, entry, entry)
						}
						return ldaptest.Search(packet, entry)
					case strings.HasPrefix(base, "CN=NTDS Settings"):
						flag := "FALSE"
						if kind == "RODC" {
							flag = "TRUE"
						}
						values := map[string][]string{"objectGUID": {strings.Repeat("a", 16)}}
						if kind != "unknown" {
							values["msDS-isRODC"] = []string{flag}
						}
						return ldaptest.Search(packet, ldap.NewEntry(base, values))
					default:
						return ldaptest.Search(packet, ldap.NewEntry(base, map[string][]string{"nETBIOSName": {"EXAMPLE"}}))
					}
				}
				return nil
			})
			root := openJoinFixtureRoot(t, t.TempDir())
			if err := root.Chmod(".", 0o700); err != nil {
				t.Fatal(err)
			}
			dir := root.Name()
			ca := server.CAPEM
			if kind == "wrongCA" {
				ca = testcert.NewAuthority(t, nil).PEM()
			}
			caPath := filepath.Join(dir, "ca.pem")
			if err := root.WriteFile("ca.pem", ca, 0o600); err != nil {
				t.Fatal(err)
			}
			host := "127.0.0.1"
			if kind == "wrongSAN" {
				host = "other.example.com"
			}
			conn, err := connectAdminLDAP(nil, server.URL, host, "admin@example.com", " \tfixture admin password \t ", caPath)
			if kind == "wrongCA" || kind == "wrongSAN" {
				if err == nil || conn != nil || submissions.Load() != 0 {
					t.Fatal("admin secret escaped failed TLS verification", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			}()
			base, name, err := discoverDomainMetadata(conn, "example.com")
			if (err == nil) != (kind == "writable") {
				t.Fatal("read-only/unknown/foreign/ambiguous metadata was accepted", kind, err)
			}
			if kind == "writable" && (base != "DC=example,DC=com" || name != "EXAMPLE") {
				t.Fatal("verified metadata was silently substituted", base, name)
			}
			if submissions.Load() != 1 || server.PlainOperations.Load() != 0 {
				t.Fatal("admin TLS bind retried or downgraded")
			}
		})
	}
}
