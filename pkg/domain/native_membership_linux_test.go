//go:build linux

package domain

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestNativeTokenProtectedMachineSessionFencesRetirement(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-native-membership-only"), time.Unix(1, 0), 1, 18); err != nil {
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
	var d *Domain
	var client *ldapclient.ADClient
	var retire atomic.Bool
	var reads atomic.Int32
	server := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
		if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		if identity != "machine" {
			t.Error("native token borrowed a user identity")
		}
		reads.Add(1)
		operation := packet.Children[1]
		base, baseOK := operation.Children[0].Value.(string)
		scope, scopeOK := operation.Children[1].Value.(int64)
		if !baseOK || !scopeOK {
			t.Error("membership search has an invalid base DN or scope")
			return nil
		}
		if base == nativeMemberBase && scope == ldap.ScopeBaseObject {
			return ldaptest.Search(packet, newAliasDirectory().root)
		}
		for _, attribute := range operation.Children[7].Children {
			if attribute.Value == "groupType" {
				return ldaptest.SearchWithControls(packet, []ldap.Control{ldap.NewControlPaging(256)})
			}
		}
		if operation.Children[6].Tag == ldap.FilterEqualityMatch && len(operation.Children[6].Children) == 2 &&
			operation.Children[6].Children[0].Value == "objectSid" {
			sid, ok := operation.Children[6].Children[1].Value.(string)
			if !ok {
				t.Error("membership search has a non-string SID assertion")
				return nil
			}
			entry := ldap.NewEntry("CN="+strings.ReplaceAll(sid, "-", "_")+","+nativeMemberBase,
				map[string][]string{"objectClass": {"foreignSecurityPrincipal"}, "objectSid": {sid}})
			return ldaptest.Search(packet, entry)
		}
		if base == "CN=alice,"+nativeMemberBase && retire.Load() {
			d.retireLDAPCandidate(ldapClientCandidate{fqdn: client.ServerHost(), client: client})
		}
		return ldaptest.Search(packet, nativeTokenEntry("S-1-5-21-5-7-6-2001", "S-1-5-21-3-6-5-2002"))
	})
	client, err = ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
		Server: server.URL, Dialer: server, Trust: server.Trust, Isolated: true, ProxySearch: true,
		DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	d, err = New(nil, Config{
		DNSDomain: "example.test", KerberosKeytab: path,
		KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", LDAPProxyReads: true, ExternalInfrastructure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDomainFixture(t, d)
	d.dcClients[client.ServerHost()] = client
	want := []string{nativeMemberSID, "S-1-5-21-5-7-6-513", "S-1-5-21-5-7-6-2001", "S-1-5-21-3-6-5-2002"}
	for _, domainOnly := range []bool{false, true} {
		got, err := d.NativeUserSIDs(nativeMemberSID, domainOnly)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("protected computed membership: %v %v", got, err)
		}
	}
	retire.Store(true)
	if got, err := d.NativeUserSIDs(nativeMemberSID, true); got != nil || !errors.Is(err, ldapattr.ErrIdentityChanged) {
		t.Fatalf("retired source published a token: %v %v", got, err)
	}
	if reads.Load() != 12 || len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 ||
		server.UserBinds.Load() != 0 || server.PlainOperations.Load() != 0 {
		t.Fatalf("native token leaked/changed source or protection: reads=%d borrowers=%d retired=%d",
			reads.Load(), len(d.ldapBorrowers), len(d.ldapRetired))
	}
}
