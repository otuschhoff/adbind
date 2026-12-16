//go:build linux

package domain

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestDatabaseProtectedLDAPCheckpointAndLeaseOwnership(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-database-fixture"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	dir := filepath.Join(t.TempDir(), "keytabs")
	if mkdirErr := os.Mkdir(dir, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	path := filepath.Join(dir, "machine.keytab")
	if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	const base = "OU=Services,DC=example,DC=test"
	var changed atomic.Bool
	source := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
		if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		if identity != "machine" {
			t.Error("database used non-machine identity")
		}
		request := packet.Children[1]
		if request.Children[0].Value == "" {
			usn := "11"
			if changed.Load() {
				usn = "12"
			}
			return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{
				"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=example,DC=test"}, "highestCommittedUSN": {usn},
			}))
		}
		if request.Children[0].Value == "CN=Schema,CN=Configuration,DC=example,DC=test" {
			var entries []*ldap.Entry
			for name, oid := range map[string]string{
				"ipService": "1.3.6.1.1.1.2.3", "ipServicePort": "1.3.6.1.1.1.1.15", "ipServiceProtocol": "1.3.6.1.1.1.1.16",
				"msSFU30Aliases": "1.2.840.113556.1.6.18.1.323",
			} {
				class, attribute := "attributeSchema", "attributeID"
				if name == "ipService" {
					class, attribute = "classSchema", "governsID"
				}
				entries = append(entries, ldap.NewEntry("CN="+name+",CN=Schema,CN=Configuration,DC=example,DC=test", map[string][]string{
					"objectClass": {class}, "lDAPDisplayName": {name}, attribute: {oid},
				}))
			}
			return ldaptest.Search(packet, entries...)
		}
		scope, ok := request.Children[1].Value.(int64)
		if !ok {
			t.Error("directory search has an invalid scope")
			return nil
		}
		if scope == ldap.ScopeBaseObject {
			return ldaptest.Search(packet, ldap.NewEntry(base, map[string][]string{"objectClass": {"organizationalUnit"}}))
		}
		entry := ldap.NewEntry("CN=svc,"+base, map[string][]string{
			"objectClass": {"ipService"}, "cn": {"svc"}, "objectGUID": {"0123456789abcdef"}, "uSNChanged": {"11"},
			"ipServicePort": {"443"}, "ipServiceProtocol": {"tcp", "udp"}, "msSFU30Aliases": {"svc-alias"},
		})
		return ldaptest.SearchWithControls(packet, []ldap.Control{ldap.NewControlPaging(directoryquery.PageSize)}, entry)
	})
	client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
		Server: source.URL, Dialer: source, Trust: source.Trust, Isolated: true, ProxySearch: true, DNSDomain: "example.test",
		KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: source.KDC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	d, err := New(nil, Config{DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", LDAPProxyReads: true, ExternalInfrastructure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDomainFixture(t, d)
	d.dcClients[client.ServerHost()] = client
	revision := d.LDAPCacheState().QueryRevision()
	check, err := d.QueryDirectoryCheckpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	session, err := d.BorrowMachineReadSession()
	if err != nil {
		t.Fatal(err)
	}
	records, readErr := nssdb.ReadServices(t.Context(), nil, session, base)
	session.Close()
	if readErr != nil || len(records) != 2 || records[0].Aliases[0] != "svc-alias" {
		t.Fatal(records, readErr)
	}
	if checkpointErr := check(t.Context()); checkpointErr != nil {
		t.Fatal("stable checkpoint rejected", checkpointErr)
	}
	changed.Store(true)
	if checkpointErr := check(t.Context()); checkpointErr == nil {
		t.Fatal("changed USN did not invalidate census")
	}
	changed.Store(false)
	check, err = d.QueryDirectoryCheckpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	d.retireLDAPCandidate(ldapClientCandidate{fqdn: client.ServerHost(), client: client})
	if err := check(t.Context()); err == nil {
		t.Fatal("retired connection survived checkpoint")
	}
	if d.LDAPCacheState().QueryRevision() != revision || len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 || source.UserBinds.Load() != 0 || source.PlainOperations.Load() != 0 {
		t.Fatal("database populated identity cache, retained source lease, or used unprotected/user reads")
	}
}
