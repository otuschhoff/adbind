//go:build linux

package automount

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

type boundedWireQuerySession struct {
	*wireSession
}

func (s boundedWireQuerySession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, maximum int) (*ldap.SearchResult, error) {
	return s.client.BoundedMachineReadContext(ctx, request, maximum)
}

func TestAutofsProtectedWireCensusWithoutPublicationOrIdentityCache(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			kt := keytab.New()
			if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-autofs-query"), time.Unix(1, 0), 1, 18); err != nil {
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
			root, objects := hierarchy("nis", fixtureBase, 520)
			var searches atomic.Int32
			server := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
				if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
					return nil
				}
				if identity != "machine" {
					t.Error("query attempted user/plain operation")
				}
				searches.Add(1)
				query := packet.Children[1]
				if query.Children[0].Value != fixtureBase {
					t.Error("query escaped explicit base")
				}
				if query.Children[1].Value == int64(ldap.ScopeBaseObject) {
					return ldaptest.Search(packet, root)
				}
				control, decodeControlErr := ldap.DecodeControl(packet.Children[2].Children[0])
				if decodeControlErr != nil {
					t.Error(decodeControlErr)
					return nil
				}
				paging, ok := control.(*ldap.ControlPaging)
				if !ok || paging.PagingSize != 128 {
					t.Error("query lost bounded strict paging")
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
				next := ldap.NewControlPaging(count)
				if end < len(objects) {
					next.Cookie = []byte(strconv.Itoa(end))
				}
				return ldaptest.SearchWithControls(packet, []ldap.Control{next}, objects[offset:end]...)
			})
			trust, err := server.Trust.WithProtection(protection)
			if err != nil {
				t.Fatal(err)
			}
			client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
				Server: server.URL, Dialer: server, Trust: trust, Protection: protection, Isolated: true,
				ProxySearch: true, DNSDomain: "example.test", KerberosKeytab: path,
				KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			session := &wireSession{client: client}
			cfg := readerConfig(t, "")
			cfg.AutomountSync = nil
			cfg.IdentityQueries = &config.IdentityQueriesConfig{Automount: config.QueryAutomountConfig{
				Enabled: true, Schema: "nis", BaseDN: fixtureBase, MasterMap: "auto.master",
			}}
			reader, err := NewQueryReader(cfg, func(context.Context) (QuerySession, error) {
				return boundedWireQuerySession{session}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			revision := client.LDAPCacheState().QueryRevision()
			maps, err := reader.Read(t.Context())
			if err != nil || len(maps) != 2 || len(maps[0].Entries) != 520 || searches.Load() != 12 || !session.closed.Load() {
				t.Fatal("incomplete protected query census", len(maps), err, searches.Load())
			}
			if server.UserBinds.Load() != 0 || server.PlainOperations.Load() != 0 || client.LDAPCacheState().QueryRevision() != revision ||
				cfg.AutomountSyncEnabled() || reader.reader.policy.Enabled {
				t.Fatal("query mutated identity state or enabled host effects")
			}
			query := ldap.NewSearchRequest(fixtureBase, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
				"(objectClass=*)", []string{"objectClass"}, nil)
			if _, err := client.BoundedMachineReadContext(t.Context(), query, automountmap.MaxBytes); err != nil {
				t.Fatal("query retained/poisoned protected connection", err)
			}
		})
	}
}
