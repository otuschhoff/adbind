//go:build linux

package domain

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestMachineReadLeaseUsesProtectedPoolAndDefersRetirement(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-lease-only"), time.Unix(1, 0), 1, 18); err != nil {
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
	server := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
		if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		if identity != "machine" {
			t.Error("read without machine authentication")
		}
		return ldaptest.Search(packet, ldap.NewEntry("OU=Maps,DC=example,DC=test", map[string][]string{"objectClass": {"organizationalUnit"}}))
	})
	client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
		Server: server.URL, Dialer: server, Trust: server.Trust, Isolated: true, ProxySearch: true,
		DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	d, err := New(nil, Config{
		DNSDomain: "machine-lease.example.test", KerberosKeytab: path,
		KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", LDAPProxyReads: true, ExternalInfrastructure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDomainFixture(t, d)
	host := client.ServerHost()
	d.dcClients[host] = client
	session, err := d.BorrowMachineReadSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if !session.Current() || !session.IsMachine() || session.DC() != host || session.Identity() != d.cfg.KerberosPrincipal || d.ldapBorrowers[client] != 1 {
		t.Fatal("reader did not pin exactly one machine lease")
	}
	request := ldap.NewSearchRequest("OU=Maps,DC=example,DC=test", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{"objectClass"}, nil)
	result, err := session.Search(t.Context(), request)
	if err != nil || len(result.Entries) != 1 {
		t.Fatal("shared machine read failed", err)
	}
	d.retireLDAPCandidate(session.candidate)
	if session.Current() || !client.ProxyReadReady() || !d.ldapRetired[client] {
		t.Fatal("retirement failed to fence lease or destroyed borrowed transport")
	}
	if result, err := session.Search(t.Context(), request); result != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
		t.Fatal("retired session continued reading", err)
	}
	session.Close()
	session.Close()
	if client.ProxyReadReady() || len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 {
		t.Fatal("last lease did not close retired client exactly once")
	}
	if server.UserBinds.Load() != 0 || server.PlainOperations.Load() != 0 {
		t.Fatal("machine read downgraded or borrowed a user identity")
	}
}
