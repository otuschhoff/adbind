//go:build linux

package certmapping

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/testcert"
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

func TestCertificateRealProtectedBinaryPagedSourceWithoutIdentityCacheWrites(t *testing.T) {
	der := testcert.DER(t, 0)
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			kt := keytab.New()
			if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-certificate-source-only"), time.Unix(1, 0), 1, 18); err != nil {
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
					t.Error("certificate mapping used nonmachine/plain source")
				}
				query := packet.Children[1]
				base, baseIsString := query.Children[0].Value.(string)
				if !baseIsString {
					t.Error("certificate search base is not a string")
					return nil
				}
				switch {
				case base == "":
					return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=example,DC=test"}}))
				case strings.HasPrefix(base, "CN=Schema,"):
					return ldaptest.Search(packet, schemaEntries(base)...)
				case base != sourceBase:
					t.Error("certificate mapping escaped explicit source base")
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultNoSuchObject)
				case query.Children[1].Value == int64(ldap.ScopeBaseObject):
					return ldaptest.Search(packet, ldap.NewEntry(sourceBase, map[string][]string{"objectClass": {"organizationalUnit"}}))
				}
				binary := false
				for _, field := range query.Children[7].Children {
					name, fieldIsString := field.Value.(string)
					if !fieldIsString {
						t.Error("certificate search attribute is not a string")
						return nil
					}
					if name == "userCertificate;binary" {
						binary = true
					} else if name != "objectClass" && name != "objectGUID" && name != "uSNChanged" && name != "cn" && name != "sAMAccountName" {
						t.Error("private or arbitrary certificate field", name)
					}
				}
				if !binary {
					t.Error("missing explicit binary transfer")
				}
				control, decodeControlErr := ldap.DecodeControl(packet.Children[2].Children[0])
				if decodeControlErr != nil {
					t.Error(decodeControlErr)
					return nil
				}
				paging, ok := control.(*ldap.ControlPaging)
				if !ok || paging.PagingSize != directoryquery.PageSize {
					t.Error("unbounded certificate page")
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
				end := min(offset+int(paging.PagingSize), 130)
				entries := make([]*ldap.Entry, 0, end-offset)
				for i := offset; i < end; i++ {
					entries = append(entries, sourceEntry(der, i, true))
				}
				next := ldap.NewControlPaging(130)
				if end < 130 {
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
				Server: server.URL, Dialer: server, Trust: trust, Protection: protection, Isolated: true, ProxySearch: true,
				DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			revision := client.LDAPCacheState().QueryRevision()
			records, err := Read(t.Context(), nil, protectedSession{client}, sourceBase)
			if err != nil || len(records) != 130 {
				t.Fatal("protected certificate census incomplete", len(records), err)
			}
			for _, record := range records {
				if len(record.Certificates) != 1 || !bytes.Equal(record.Certificates[0], der) {
					t.Fatal("binary DER transfer changed certificate")
				}
			}
			if pages.Load() != 4 || server.UserBinds.Load() != 0 || server.PlainOperations.Load() != 0 || client.LDAPCacheState().QueryRevision() != revision {
				t.Fatal("certificate census lost paging/protection or mutated cache", pages.Load(), server.UserBinds.Load(), server.PlainOperations.Load())
			}
		})
	}
}
