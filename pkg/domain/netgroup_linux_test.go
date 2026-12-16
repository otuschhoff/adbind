//go:build linux

package domain

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestNetgroupProtectedMachineReadsDoNotCacheOrSurviveRetirement(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-netgroup-only"), time.Unix(1, 0), 1, 18); err != nil {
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
	const base = "OU=Netgroups,DC=example,DC=test"
	var d *Domain
	var client *ldapclient.ADClient
	var retire, oversize atomic.Bool
	var searches atomic.Int32
	source := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
		if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		if identity != "machine" {
			t.Error("netgroup used user-bound identity")
		}
		searches.Add(1)
		if retire.Load() {
			d.retireLDAPCandidate(ldapClientCandidate{fqdn: client.ServerHost(), client: client})
		}
		if packet.Children[1].Children[0].Value == "" {
			return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{
				"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=example,DC=test"},
			}))
		}
		if packet.Children[1].Children[0].Value == "CN=Schema,CN=Configuration,DC=example,DC=test" {
			var entries []*ldap.Entry
			for name, oid := range map[string]string{
				"nisNetgroup": "1.3.6.1.1.1.2.8", "nisNetgroupTriple": "1.3.6.1.1.1.1.14", "memberNisNetgroup": "1.3.6.1.1.1.1.13",
			} {
				class, attribute := "attributeSchema", "attributeID"
				if name == "nisNetgroup" {
					class, attribute = "classSchema", "governsID"
				}
				entries = append(entries, ldap.NewEntry("CN="+name+",CN=Schema,CN=Configuration,DC=example,DC=test",
					map[string][]string{"objectClass": {class}, "lDAPDisplayName": {name}, attribute: {oid}}))
			}
			return ldaptest.Search(packet, entries...)
		}
		scope, ok := packet.Children[1].Children[1].Value.(int64)
		if !ok {
			t.Error("netgroup search has an invalid scope")
			return nil
		}
		if scope == ldap.ScopeBaseObject {
			return ldaptest.Search(packet, ldap.NewEntry(base, map[string][]string{"objectClass": {"organizationalUnit"}}))
		}
		triple := "(HOST,user,domain)"
		if oversize.Load() {
			triple = strings.Repeat("x", netgroup.MaxBytes)
		}
		entry := ldap.NewEntry("CN=root,"+base, map[string][]string{
			"objectClass": {"nisNetgroup"}, "cn": {"root"}, "uSNChanged": {"7"},
			"objectGUID": {"0123456789abcdef"}, "nisNetgroupTriple": {triple},
		})
		return ldaptest.SearchWithControls(packet, []ldap.Control{ldap.NewControlPaging(netgroup.PageSize)}, entry)
	})
	client, err = ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
		Server: source.URL, Dialer: source, Trust: source.Trust, Isolated: true, ProxySearch: true,
		DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: source.KDC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	d, err = New(nil, Config{
		DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST",
		LDAPProxyReads: true, ExternalInfrastructure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDomainFixture(t, d)
	d.dcClients[client.ServerHost()] = client
	read := func() ([]netgroup.Triple, error) {
		session, sessionErr := d.BorrowMachineReadSession()
		if sessionErr != nil {
			return nil, sessionErr
		}
		defer session.Close()
		return netgroup.Read(t.Context(), nil, session, base, "root")
	}
	revision := d.LDAPCacheState().QueryRevision()
	got, err := read()
	if err != nil || len(got) != 1 || got[0] != (netgroup.Triple{Host: "HOST", User: "user", Domain: "domain"}) {
		t.Fatal("protected reader failed", got, err)
	}
	if searches.Load() != 5 || d.LDAPCacheState().QueryRevision() != revision {
		t.Fatal("netgroup scan populated identity cache or skipped source coherence", searches.Load())
	}
	oversize.Store(true)
	if got, err := read(); got != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded) {
		t.Fatal("oversized LDAP source bypassed pre-accumulation bound", got, err)
	}
	oversize.Store(false)
	retire.Store(true)
	if got, err := read(); got != nil || err == nil || errors.Is(err, netgroup.ErrNotFound) {
		t.Fatal("retired source published a result/absence", got, err)
	}
	if len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 || source.UserBinds.Load() != 0 || source.PlainOperations.Load() != 0 {
		t.Fatal("netgroup source leaked a lease or used unprotected/user credentials")
	}
}
