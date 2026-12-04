package ldap_test

import (
	"testing"

	"github.com/otuschhoff/adbind/ad/ldap"
)

func TestSDKDistinguishedName(t *testing.T) {
	t.Parallel()
	base := mustParseDN(t, "CN=Configuration,DC=Example,DC=Test")
	child := mustParseDN(t, `CN=NTDS Settings,CN=Smith\, Alice+UID=42,cn=configuration,dc=example,dc=test`)
	equivalent := mustParseDN(t, `cn=ntds settings,uid=42+cn=smith\2c alice,CN=CONFIGURATION,DC=EXAMPLE,DC=TEST`)
	outside := mustParseDN(t, `CN=NTDS Settings,CN=OtherConfiguration,DC=example,DC=test`)
	if !child.EqualFold(equivalent) || !base.AncestorOf(child) || base.AncestorOf(base) ||
		!base.EqualOrAncestorOf(base) || base.EqualOrAncestorOf(outside) || child.AncestorOf(base) {
		t.Fatal("parsed DN equality or containment differs")
	}
	if !child.EqualFold(mustParseDN(t, child.String())) {
		t.Fatal("normalized DN did not round-trip")
	}
	rdns := child.RDNs()
	if len(rdns) != 5 || len(rdns[1].Attributes) != 2 || rdns[0].Attributes[0].Value != "NTDS Settings" ||
		rdns[1].Attributes[0].Value != "Smith, Alice" {
		t.Fatalf("unexpected DN components: %v", rdns)
	}
	rdns[0].Attributes[0].Value = "changed"
	if !child.EqualFold(equivalent) || !mustParseDN(t, "").AncestorOf(child) {
		t.Fatal("detached RDN or empty-root semantics failed")
	}
	if _, err := ldap.ParseDN("CN"); err == nil {
		t.Fatal("malformed DN accepted")
	}
}

func mustParseDN(t *testing.T, raw string) *ldap.DN {
	t.Helper()
	dn, err := ldap.ParseDN(raw)
	if err != nil {
		t.Fatal(err)
	}
	return dn
}

func TestSDKFilterSyntax(t *testing.T) {
	t.Parallel()
	escaped := ldap.EscapeFilter("a*(b)\\\x00\xff\x80")
	if escaped != `a\2a\28b\29\5c\00\ff\80` {
		t.Fatalf("unexpected escape: %q", escaped)
	}
	if err := ldap.ValidateFilter("(cn=" + escaped + ")"); err != nil {
		t.Fatal(err)
	}
	for _, malformed := range []string{"", "(cn=abc", "(cn=abc))", `(cn=\z0)`} {
		t.Run(malformed, func(t *testing.T) {
			err := ldap.ValidateFilter(malformed)
			if err == nil {
				t.Fatal("malformed filter accepted")
			}
			if code, ok := ldap.ResultCode(err); ok {
				t.Fatalf("local parser error classified as server result %d", code)
			}
		})
	}
}
