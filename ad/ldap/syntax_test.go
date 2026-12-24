package ldap_test

import (
	"errors"
	"strings"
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

func TestDomainBaseDNHelpers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		domain string
		want   string
	}{
		{domain: "example.com", want: "DC=example,DC=com"},
		{domain: "sub.corp.example.test", want: "DC=sub,DC=corp,DC=example,DC=test"},
		{domain: "single", want: "DC=single"},
		{domain: "a+b.example.com", want: `DC=a\+b,DC=example,DC=com`},
	} {
		got, err := ldap.DomainBaseDNString(tc.domain)
		if err != nil || got != tc.want {
			t.Fatalf("DomainBaseDNString(%q) = (%q, %v), want (%q, nil)", tc.domain, got, err, tc.want)
		}
		parsed, err := ldap.ParseDomainBaseDN(tc.domain)
		if err != nil || !parsed.EqualFold(mustParseDN(t, tc.want)) {
			t.Fatalf("ParseDomainBaseDN(%q) = (%v, %v), want %q", tc.domain, parsed, err, tc.want)
		}
	}

	for _, bad := range []string{
		"",
		" ",
		"example.com ",
		" example.com",
		"example com",
		".example.com",
		"example.com.",
		"example..com",
		"example\n.com",
		string([]byte{0xff, 0xfe}),
	} {
		if _, err := ldap.DomainBaseDNString(bad); err == nil {
			t.Errorf("DomainBaseDNString(%q) succeeded, want error", bad)
		}
		if _, err := ldap.ParseDomainBaseDN(bad); err == nil {
			t.Errorf("ParseDomainBaseDN(%q) succeeded, want error", bad)
		}
	}
}

func TestDNOUPathLeafValueAndSplitAttributeOption(t *testing.T) {
	t.Parallel()

	dn := mustParseDN(t, `CN=Alice\, Jr.,OU=Engineering,OU=Users,DC=example,DC=test`)
	if got := dn.LeafValue(); got != "Alice, Jr." {
		t.Fatalf("LeafValue() = %q, want %q", got, "Alice, Jr.")
	}
	if got := dn.OUPath(); got != "Users / Engineering" {
		t.Fatalf("OUPath() = %q, want %q", got, "Users / Engineering")
	}
	rootOnly := mustParseDN(t, "DC=example,DC=test")
	if got := rootOnly.OUPath(); got != "" {
		t.Fatalf("rootOnly.OUPath() = %q, want empty", got)
	}
	var nilDN *ldap.DN
	if nilDN.LeafValue() != "" || nilDN.OUPath() != "" || nilDN.String() != "" || nilDN.CanonicalString() != "" || len(nilDN.RDNs()) != 0 {
		t.Fatal("nil DN helpers should return zero values")
	}
	if gotCanon, wantCanon := dn.CanonicalString(), ldap.FormatRDNs(dn.RDNs()); gotCanon != wantCanon {
		t.Fatalf("CanonicalString() = %q, want %q", gotCanon, wantCanon)
	}
	var nilClient *ldap.Client
	if closeErr := nilClient.Close(t.Context()); closeErr != nil {
		t.Fatalf("nil Client.Close() = %v, want nil", closeErr)
	}
	if _, searchErr := nilClient.Search(t.Context(), nil); !errors.Is(searchErr, ldap.ErrClosed) {
		t.Fatalf("nil Client.Search() err = %v, want ErrClosed", searchErr)
	}
	if _, mutErr := nilClient.Mutate(t.Context(), ldap.MutationRequest{}); !errors.Is(mutErr, ldap.ErrClosed) {
		t.Fatalf("nil Client.Mutate() err = %v, want ErrClosed", mutErr)
	}
	if prof := nilClient.ReadProfile(); prof != ldap.DefaultReadProfile() {
		t.Fatalf("nil Client.ReadProfile() = %+v, want DefaultReadProfile", prof)
	}

	domBase, base, err := ldap.ResolveSearchBase("example.test", "")
	if err != nil || !domBase.EqualFold(base) || !domBase.EqualFold(mustParseDN(t, "DC=example,DC=test")) {
		t.Fatalf("ResolveSearchBase(default) = (%v, %v, %v)", domBase, base, err)
	}
	domBase, base, err = ldap.ResolveSearchBase("example.test", "OU=Users,DC=example,DC=test")
	if err != nil || !base.EqualFold(mustParseDN(t, "OU=Users,DC=example,DC=test")) {
		t.Fatalf("ResolveSearchBase(sub) = (%v, %v, %v)", domBase, base, err)
	}
	if _, _, err := ldap.ResolveSearchBase("example.test", "OU=Users,DC=other,DC=test"); err == nil {
		t.Fatal("ResolveSearchBase accepted outside base DN")
	}

	// InSameDomain excludes child domains and DNS partitions.
	if !dn.InSameDomain(domBase) {
		t.Fatalf("%q should be in same domain as %q", dn, domBase)
	}
	childDomainObj := mustParseDN(t, "CN=Bob,OU=Users,DC=child,DC=example,DC=test")
	if childDomainObj.InSameDomain(domBase) {
		t.Fatalf("child domain object %q must not be in same domain as %q", childDomainObj, domBase)
	}
	if domBase.InSameDomain(domBase) {
		t.Fatal("domain root itself must not satisfy strict InSameDomain")
	}

	// IsDeletedObject detects Deleted Objects container and DEL marker.
	if dn.IsDeletedObject() {
		t.Fatalf("%q should not be deleted", dn)
	}
	deleted := mustParseDN(t, `CN=Former\0ADEL:1234,CN=Deleted Objects,DC=example,DC=test`)
	if !deleted.IsDeletedObject() {
		t.Fatalf("%q should be detected as deleted", deleted)
	}

	// SplitDomainTail separates relative non-DC prefix from ,DC=... tail.
	rel, tail := dn.SplitDomainTail()
	if !strings.EqualFold(rel, `CN=Alice\, Jr.,OU=Engineering,OU=Users`) || !strings.EqualFold(tail, ",DC=example,DC=test") {
		t.Fatalf("SplitDomainTail() = (%q, %q)", rel, tail)
	}
	rootRel, rootTail := domBase.SplitDomainTail()
	if !strings.EqualFold(rootRel, "DC=example,DC=test") || rootTail != "" {
		t.Fatalf("SplitDomainTail(root) = (%q, %q)", rootRel, rootTail)
	}

	for _, tc := range []struct {
		in        string
		base      string
		opt       string
		truncated bool
	}{
		{"member", "member", "", false},
		{"member;range=0-1499", "member", "range=0-1499", true},
		{"member;RANGE=1500-2999", "member", "RANGE=1500-2999", true},
		{"member;range=1500-*", "member", "range=1500-*", false},
		{"userCertificate;binary", "userCertificate", "binary", false},
	} {
		base, opt, trunc := ldap.SplitAttributeOption(tc.in)
		if base != tc.base || opt != tc.opt || trunc != tc.truncated {
			t.Errorf("SplitAttributeOption(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.in, base, opt, trunc, tc.base, tc.opt, tc.truncated)
		}
	}
}
