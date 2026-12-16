//go:build linux

package sshkeys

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

func TestSSHRealProtectedPagedSourcesWithoutIdentityCacheWrites(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			kt := keytab.New()
			if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-public-ssh-source"), time.Unix(1, 0), 1, 18); err != nil {
				t.Fatal(err)
			}
			body, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(body)
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := root.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			if chmodErr := root.Chmod(".", 0o700); chmodErr != nil {
				t.Fatal(chmodErr)
			}
			path := filepath.Join(dir, "machine.keytab")
			if writeFileErr := root.WriteFile("machine.keytab", body, 0o600); writeFileErr != nil {
				t.Fatal(writeFileErr)
			}
			_, text := testKey(t, 4)
			var pages atomic.Int32
			var hostRead atomic.Bool
			server := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
				if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
					return nil
				}
				if identity != "machine" {
					t.Error("SSH source attempted nonmachine/plain read")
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
					p := userProfile()
					if hostRead.Load() {
						p = hostProfile()
					}
					if strings.Contains(string(query.Children[6].Bytes()), "ldapPublicKey") {
						p = auxiliaryProfile()
					}
					entries := []*ldap.Entry{ldap.NewEntry("CN="+p.Class+","+base, map[string][]string{
						"objectClass": {"classSchema"}, "lDAPDisplayName": {p.Class}, "governsID": {p.ClassOID},
					})}
					for name, oid := range p.Attributes {
						entries = append(entries, ldap.NewEntry("CN="+name+","+base, map[string][]string{"objectClass": {"attributeSchema"}, "lDAPDisplayName": {name}, "attributeID": {oid}}))
					}
					return ldaptest.Search(packet, entries...)
				case base != sourceBase:
					t.Error("SSH read escaped explicit source")
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultNoSuchObject)
				case query.Children[1].Value == int64(ldap.ScopeBaseObject):
					return ldaptest.Search(packet, ldap.NewEntry(sourceBase, map[string][]string{"objectClass": {"organizationalUnit"}}))
				}
				for _, field := range query.Children[7].Children {
					name, nameOK := field.Value.(string)
					if !nameOK {
						t.Errorf("expected string attribute name, got %T", field.Value)
						return nil
					}
					if !strings.EqualFold(name, "objectClass") && !strings.EqualFold(name, "objectGUID") && !strings.EqualFold(name, "uSNChanged") && !strings.EqualFold(name, "cn") {
						p := userProfile()
						if hostRead.Load() {
							p = hostProfile()
						}
						if _, ok := p.Attributes[name]; !ok {
							t.Errorf("nonpublic attribute requested: %s", name)
						}
					}
				}
				control, decodeControlErr := ldap.DecodeControl(packet.Children[2].Children[0])
				if decodeControlErr != nil {
					t.Error(decodeControlErr)
					return nil
				}
				paging, ok := control.(*ldap.ControlPaging)
				if !ok || paging.PagingSize != directoryquery.PageSize {
					t.Error("unbounded SSH source page")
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
					name := fmt.Sprintf("user-%03d", i)
					if hostRead.Load() {
						name = fmt.Sprintf("host-%03d.example.test", i)
					}
					entry := sourceEntry(name, hostRead.Load(), text)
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
			client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
				Server: server.URL, Dialer: server, Trust: trust, Protection: protection, Isolated: true,
				ProxySearch: true, DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			revision := client.LDAPCacheState().QueryRevision()
			for _, host := range []bool{false, true} {
				hostRead.Store(host)
				read := ReadUsers
				if host {
					read = ReadHosts
				}
				records, err := read(t.Context(), nil, protectedSession{client}, sourceBase)
				if err != nil || len(records) != 260 || len(records[0].Keys) != 1 {
					t.Fatal("protected census incomplete", len(records), err)
				}
			}
			if pages.Load() != 12 || server.UserBinds.Load() != 0 || server.PlainOperations.Load() != 0 || client.LDAPCacheState().QueryRevision() != revision {
				t.Fatal("SSH query lost bounded machine coverage or wrote identity cache", pages.Load(), server.UserBinds.Load(), server.PlainOperations.Load())
			}
		})
	}
}
