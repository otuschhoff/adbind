//go:build linux

package adbind

import (
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/ldap/v3"
)

func TestLinuxCachePeerRefusesUnimplementedMetadata(t *testing.T) {
	peer := &linuxCachePeer{}
	server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
		return peer.reply(packet, "machine")
	})
	conn, err := ldap.DialURL(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if connCloseErr := conn.Close(); connCloseErr != nil {
			t.Error(connCloseErr)
		}
	})
	config, err := server.Trust.TLSConfig("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.StartTLS(config); err != nil {
		t.Fatal(err)
	}
	for _, query := range []*ldap.SearchRequest{
		cacheExecutableQuery("dc=example,dc=test", "(objectClass=*)", "objectGUID"),
		cacheExecutableQuery("", "(objectClass=*)", "rootDomainNamingContext"),
		cacheExecutableQuery("", "(objectClass=*)", "configurationNamingContext"),
		cacheExecutableQuery("cn=System,dc=example,dc=test", "(objectClass=trustedDomain)", "trustPartner"),
		cacheExecutableQuery("cn=Sites,cn=Configuration,dc=example,dc=test", "(objectClass=site)", "cn"),
		cacheExecutableQuery("cn=Partitions,cn=Configuration,dc=example,dc=test", "(objectClass=crossRef)", "nETBIOSName"),
	} {
		if result, err := conn.Search(query); result != nil && len(result.Entries) != 0 || !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
			t.Fatalf("unimplemented metadata invented a successful result: %+v %v", result, err)
		}
	}
	for _, query := range []*ldap.SearchRequest{
		cacheExecutableQuery("", "(objectClass=*)", "defaultNamingContext", "highestCommittedUSN"),
		cacheExecutableQuery("", "(objectClass=*)", "dsServiceName", "configurationNamingContext"),
		cacheExecutableQuery("cn=NTDS Settings,cn=DC,cn=Configuration,dc=example,dc=test", "(objectClass=nTDSDSA)", "msDS-isRODC", "objectGUID"),
		cacheExecutableQuery("cn=Cache,dc=example,dc=test", "(objectClass=*)", "cn"),
		cacheExecutableQuery("dc=example,dc=test", "(sAMAccountName=alice)", "cn"),
	} {
		if result, err := conn.Search(query); err != nil || len(result.Entries) != 1 {
			t.Fatalf("supported bootstrap/cache/auth lookup failed: %+v %v", result, err)
		}
	}
}
