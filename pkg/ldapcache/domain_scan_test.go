package ldapcache

import (
	"strings"
	"testing"
)

func TestDomainForDNFastMatchesSlowParser(t *testing.T) {
	cases := []string{
		"",
		"cn=alice,ou=users,dc=example,dc=test",
		"CN=Alice,OU=Users,DC=EXAMPLE,DC=TEST",
		"  cn = alice , ou = users , dc = Example , dc = Test  ",
		"cn=Doe\\, John,ou=users,dc=example,dc=test",
		"cn=a\\=b,ou=users,dc=example,dc=test",
		"cn=alice+uid=1001,dc=example,dc=test",
		"cn=#04024869,dc=example,dc=test",
		"cn=\"quoted,name\",dc=example,dc=test",
		"cn=alice;dc=example;dc=test",
		"0.9.2342.19200300.100.1.25=example,dc=test",
		"cn=üser,dc=exämple,dc=test",
		"cn=alice,ou=users",
		"not-a-dn",
		"dc=example,",
		",dc=example",
		"cn=,dc=example,dc=test",
		"123.=bad,dc=example,dc=test",
		"-bad=val,dc=example,dc=test",
	}
	for _, dn := range cases {
		got := DomainForDN(dn)
		want := domainForDNSlow(dn)
		if got != want {
			t.Errorf("DomainForDN(%q) = %q, want %q", dn, got, want)
		}
	}
}

func TestEqualFoldKeyFastMatchesUnicode(t *testing.T) {
	cases := []string{
		"",
		"S-1-5-21-921433537-112512025-969971156-1001",
		"user000001",
		"User000001",
		"USER000001",
		"collision",
		"COLLISION",
		"kelvin\u212a",
		"kelvink",
		"long\u017f",
		"longs",
		"Straße",
		"ÜBER",
		"über",
	}
	for _, value := range cases {
		got := EqualFoldKey(value)
		want := equalFoldKeyUnicode(value)
		if got != want {
			t.Errorf("EqualFoldKey(%q) = %q, want %q", value, got, want)
		}
		if !strings.EqualFold(got, value) {
			t.Errorf("EqualFoldKey(%q) = %q does not EqualFold original", value, got)
		}
	}
}
