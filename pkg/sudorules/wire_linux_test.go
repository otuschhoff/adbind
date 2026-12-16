//go:build linux

package sudorules

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

type protectedSession struct{ client *ldapclient.ADClient }

func (s protectedSession) DC() string       { return "dc.example.test" }
func (s protectedSession) Identity() string { return "MACHINE$@EXAMPLE.TEST" }
func (s protectedSession) IsMachine() bool  { return true }
func (s protectedSession) Current() bool    { return true }
func (s protectedSession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, maximum int) (*ldap.SearchResult, error) {
	return s.client.BoundedMachineReadContext(ctx, request, maximum)
}

func TestSudoRealProtectedPagedSourceWithoutIdentityCacheWrites(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			kt := keytab.New()
			if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-public-sudo-source"), time.Unix(1, 0), 1, 18); err != nil {
				t.Fatal(err)
			}
			body, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(body)
			dir := filepath.Join(t.TempDir(), "credentials")
			if mkdirErr := os.Mkdir(dir, 0o700); mkdirErr != nil {
				t.Fatal(mkdirErr)
			}
			path := filepath.Join(dir, "machine.keytab")
			if writeFileErr := os.WriteFile(path, body, 0o600); writeFileErr != nil {
				t.Fatal(writeFileErr)
			}
			var pages atomic.Int32
			server := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
				if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
					return nil
				}
				if identity != "machine" {
					t.Error("sudo attempted nonmachine/plain read")
				}
				query := packet.Children[1]
				base, baseOK := query.Children[0].Value.(string)
				if !baseOK {
					t.Errorf("expected string search base, got %T", query.Children[0].Value)
					return nil
				}
				switch {
				case base == "":
					return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=example,DC=test"}}))
				case strings.HasPrefix(base, "CN=Schema,"):
					profile := sudoProfile()
					entries := []*ldap.Entry{ldap.NewEntry("CN=sudoRole,"+base, map[string][]string{"objectClass": {"classSchema"}, "lDAPDisplayName": {profile.Class}, "governsID": {profile.ClassOID}})}
					for name, oid := range profile.Attributes {
						entries = append(entries, ldap.NewEntry("CN="+name+","+base, map[string][]string{"objectClass": {"attributeSchema"}, "lDAPDisplayName": {name}, "attributeID": {oid}}))
					}
					return ldaptest.Search(packet, entries...)
				case base != sourceBase:
					t.Error("sudo read escaped explicit base")
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultNoSuchObject)
				case query.Children[1].Value == int64(ldap.ScopeBaseObject):
					return ldaptest.Search(packet, ldap.NewEntry(sourceBase, map[string][]string{"objectClass": {"organizationalUnit"}}))
				}
				seen := map[string]bool{}
				for _, field := range query.Children[7].Children {
					name, nameOK := field.Value.(string)
					if !nameOK {
						t.Errorf("expected string attribute name, got %T", field.Value)
						return nil
					}
					lower := strings.ToLower(name)
					if seen[lower] {
						t.Error("duplicate requested attribute", name)
					}
					seen[lower] = true
					if lower != "objectclass" && lower != "objectguid" && lower != "usnchanged" && canonicalAttribute(name) == "" {
						t.Error("private attribute requested", name)
					}
				}
				control, decodeControlErr := ldap.DecodeControl(packet.Children[2].Children[0])
				if decodeControlErr != nil {
					t.Error(decodeControlErr)
					return nil
				}
				paging, ok := control.(*ldap.ControlPaging)
				if !ok || paging.PagingSize != directoryquery.PageSize {
					t.Error("unbounded sudo page")
					return nil
				}
				offset := 0
				if len(paging.Cookie) > 0 {
					offset, decodeControlErr = strconv.Atoi(string(paging.Cookie))
					if decodeControlErr != nil {
						t.Error(decodeControlErr)
						return nil
					}
				}
				end := min(offset+int(paging.PagingSize), 260)
				entries := make([]*ldap.Entry, 0, end-offset)
				for i := offset; i < end; i++ {
					entry := sourceEntry(fmt.Sprintf("rule-%03d", i))
					for _, attr := range entry.Attributes {
						if attr.Name == "objectGUID" {
							attr.Values = []string{fmt.Sprintf("%016d", i+1)}
							attr.ByteValues = [][]byte{[]byte(attr.Values[0])}
						}
					}
					entries = append(entries, entry)
				}
				next := ldap.NewControlPaging(260)
				if end < 260 {
					next.Cookie = []byte(strconv.Itoa(end))
				}
				pages.Add(1)
				return ldaptest.SearchWithControls(packet, []ldap.Control{next}, entries...)
			})
			trust, err := server.Trust.WithProtection(protection)
			if err != nil {
				t.Fatal(err)
			}
			client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{Server: server.URL, Dialer: server, Trust: trust, Protection: protection, Isolated: true, ProxySearch: true, DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			revision := client.LDAPCacheState().QueryRevision()
			records, err := Read(t.Context(), nil, protectedSession{client}, sourceBase)
			if err != nil || len(records) != 260 || len(records[0].Values("sudoCommand")) != 2 {
				t.Fatal("protected sudo census incomplete", len(records), err)
			}
			if pages.Load() != 6 || server.UserBinds.Load() != 0 || server.PlainOperations.Load() != 0 || client.LDAPCacheState().QueryRevision() != revision {
				t.Fatal("sudo lost protected paging or mutated identity cache", pages.Load(), server.UserBinds.Load(), server.PlainOperations.Load())
			}
		})
	}
}
