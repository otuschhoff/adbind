//go:build linux

package automount

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

type wireSession struct {
	client *ldapclient.ADClient
	closed atomic.Bool
}

func (s *wireSession) DC() string       { return s.client.ServerHost() }
func (s *wireSession) Identity() string { return "MACHINE$@EXAMPLE.TEST" }
func (s *wireSession) IsMachine() bool  { return true }
func (s *wireSession) Current() bool    { return !s.closed.Load() && s.client.ProxyReadReady() }
func (s *wireSession) Close()           { s.closed.Store(true) }
func (s *wireSession) Search(ctx context.Context, q *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.client.MachineReadContext(ctx, q)
}

func TestProtectedWireSnapshotPagingAndLargePageWithoutProxyListener(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			kt := keytab.New()
			if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-automount-only"), time.Unix(1, 0), 1, 18); err != nil {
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
			keyPath := filepath.Join(dir, "machine.keytab")
			if writeFileErr := os.WriteFile(keyPath, body, 0o600); writeFileErr != nil {
				t.Fatal(writeFileErr)
			}
			root, objects := hierarchy("rfc2307bis", fixtureBase, 30)
			for _, entry := range objects[3:] {
				set(entry, "automountInformation", "server:/"+strings.Repeat("x", MaxValueBytes-8))
			}
			var searches atomic.Int32
			server := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
				if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
					return nil
				}
				if identity != "machine" {
					t.Error("map data was requested without machine authentication")
				}
				searches.Add(1)
				query := packet.Children[1]
				if query.Children[0].Value != fixtureBase || query.Children[2].Value != int64(ldap.NeverDerefAliases) {
					t.Error("protected wire query escaped selected base or dereferenced aliases")
				}
				if query.Children[1].Value == int64(ldap.ScopeBaseObject) {
					return ldaptest.Search(packet, root)
				}
				page, decodeControlErr := ldap.DecodeControl(packet.Children[2].Children[0])
				if decodeControlErr != nil {
					t.Error(decodeControlErr)
					return nil
				}
				paging, ok := page.(*ldap.ControlPaging)
				if !ok {
					t.Error("search lacked paging")
					return nil
				}
				offset := 0
				if len(paging.Cookie) != 0 {
					offset, _ = strconv.Atoi(string(paging.Cookie))
				}
				end := min(offset+int(paging.PagingSize), len(objects))
				count, countErr := fixturePagingCount(len(objects))
				if countErr != nil {
					t.Error(countErr)
					return nil
				}
				control := ldap.NewControlPaging(count)
				if end < len(objects) {
					control.Cookie = []byte(strconv.Itoa(end))
				}
				return ldaptest.SearchWithControls(packet, []ldap.Control{control}, objects[offset:end]...)
			})
			trust, err := server.Trust.WithProtection(protection)
			if err != nil {
				t.Fatal(err)
			}
			client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
				Server: server.URL, Dialer: server, Trust: trust, Protection: protection, Isolated: true,
				ProxySearch: true, DNSDomain: "example.test", KerberosKeytab: keyPath,
				KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			session := &wireSession{client: client}
			cfg := readerConfig(t, "winbind: {enabled: false}\nlisteners: {ldap: {enabled: false}, dns: {enabled: false}, kerberos: {enabled: false}}\n")
			r, err := NewReader(cfg, func(context.Context) (Session, error) { return session, nil })
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := r.Read(t.Context())
			if err != nil || snapshot == nil || len(snapshot.Maps[0].Entries) != 30 || searches.Load() != 4 || !session.closed.Load() {
				for cause := errors.Unwrap(err); cause != nil; cause = errors.Unwrap(cause) {
					t.Logf("synthetic protected wire search cause: %T: %v", cause, cause)
				}
				t.Fatal("protected >1 MiB page failed full bounded snapshot", err, searches.Load())
			}
			if server.UserBinds.Load() != 0 || server.PlainOperations.Load() != 0 || !client.ProxyReadReady() {
				t.Fatal("machine read enabled a user bind, downgraded, or lost its leased connection")
			}
			query := ldap.NewSearchRequest(fixtureBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, MaxObjects+1, 0, false,
				snapshotFilter, snapshotAttributes(), []ldap.Control{ldap.NewControlPaging(500)})
			if result, err := client.ProxyReadContext(t.Context(), query); result != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded) {
				t.Fatal("larger machine read accidentally relaxed proxy result budget", err)
			}
			if _, err := client.MachineReadContext(t.Context(), ldap.NewSearchRequest(fixtureBase, ldap.ScopeBaseObject, 0, 1, 0, false, "(objectClass=*)", []string{"objectClass"}, nil)); err != nil {
				t.Fatal("bounded cancellation did not join producer before reuse", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if result, err := client.MachineReadContext(ctx, query); result != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("canceled protected read returned empty success", err)
			}
		})
	}
}
