package trustdomain

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

type searchFunc func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (f searchFunc) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) { return f(r) }

func TestTrustEnumerationFailures(t *testing.T) {
	cause := errors.New("trust search failed")
	d := NewTrustDomain(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return nil, cause }), nil, "DC=test", "", "", "", true)
	if entries, err := d.ListTrustedDomains(); entries != nil || !errors.Is(err, cause) {
		t.Fatalf("trust search lost cause: %+v %v", entries, err)
	}
	for _, result := range []*ldap.SearchResult{
		nil,
		{Entries: []*ldap.Entry{nil}},
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=valid", map[string][]string{"flatName": {"VALID"}}), nil}},
	} {
		malformed := NewTrustDomain(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return result, nil }), nil, "DC=test", "", "", "", true)
		if entries, err := malformed.ListTrustedDomains(); entries != nil || err == nil {
			t.Fatalf("malformed enumeration returned partial success: %+v %v", entries, err)
		}
	}
	d = NewTrustDomain(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Fatal("unconfigured trust base searched")
		return nil, nil
	}), nil, "", "", "", "", true)
	if entries, err := d.ListTrustedDomains(); entries != nil || err == nil {
		t.Fatal("unconfigured base accepted")
	}
	d = NewTrustDomain(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{}, nil
	}), nil, "DC=test", "", "", "", true)
	if entries, err := d.ListTrustedDomains(); err != nil || entries == nil || len(entries) != 0 {
		t.Fatalf("valid empty enumeration rejected: %v %v", entries, err)
	}
}

func TestTrustEnumerationValuesAndCompatibility(t *testing.T) {
	for _, test := range []struct {
		kind, attrs, direction, state string
		want                          TrustedDomainInfo
	}{
		{"1", "0", "1", "1", TrustedDomainInfo{TrustType: "External", Inbound: true, Online: true}},
		{"2", "0", "2", "3", TrustedDomainInfo{TrustType: "Forest", Outbound: true}},
		{"3", "8", "3", "2", TrustedDomainInfo{TrustType: "Routed (via joined.test)", Inbound: true, Outbound: true, Forest: true, Online: true}},
		{"3", "32", "0", "", TrustedDomainInfo{TrustType: "Routed (via joined.test)", Forest: true}},
		{"invalid", "invalid", "invalid", "invalid", TrustedDomainInfo{TrustType: "Trusted"}},
	} {
		d := NewTrustDomain(searchFunc(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if r.BaseDN != "CN=System,DC=test" || r.Scope != ldap.ScopeWholeSubtree || r.Filter != "(objectClass=trustedDomain)" ||
				!reflect.DeepEqual(r.Attributes, []string{"flatName", "trustPartner", "securityIdentifier", "trustType", "trustAttributes", "trustDirection", "trustState"}) {
				t.Errorf("trust request: %+v", r)
			}

			attrs := map[string][]string{
				"flatName": {"TRUST"}, "trustPartner": {"trusted.test"}, "securityIdentifier": {string([]byte{1, 1, 0, 0, 0, 0, 0, 5, 42, 0, 0, 0})},
				"trustType": {test.kind}, "trustAttributes": {test.attrs}, "trustDirection": {test.direction}, "trustState": {test.state},
			}
			upper := make(map[string][]string, len(attrs))
			for name, values := range attrs {
				upper[strings.ToUpper(name)] = values
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=ignored", nil), ldap.NewEntry("CN=trust", upper)}}, nil
		}), nil, "DC=test", "joined.test", "", "", true)
		want := test.want
		want.Domain, want.DNSDomain, want.SID = "TRUST", "trusted.test", "S-1-5-42"
		got, err := d.ListTrustedDomains()
		if err != nil || !reflect.DeepEqual(got, []TrustedDomainInfo{want}) {
			t.Fatalf("trust = %+v %v, want %+v", got, err, want)
		}
	}
	if got := FormatTrustType(2, true, ""); got != "Routed" {
		t.Fatal(got)
	}
}

func TestUnusedTrustedConnectorsRemainExplicitlyUnsupported(t *testing.T) {
	for _, config := range []struct{ target, joined, keytab, principal string }{
		{"", "", "", ""},
		{"trusted.test", "", "", ""},
		{"trusted.test", "", "keytab", "principal"},
		{"trusted.test", "joined.test", "keytab", "principal"},
	} {
		d := NewTrustDomain(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			t.Fatal("unsupported connector attempted a directory query")
			return nil, nil
		}), nil, "", config.joined, config.keytab, config.principal, true)
		if value, err := d.GetTrustedDomainGUID(config.target); value != "" || err == nil {
			t.Fatal("unused trusted GUID placeholder claimed success")
		}
		if values, err := d.GetTrustedDomainSites(config.target); values != nil || err == nil {
			t.Fatal("unused trusted sites placeholder claimed success")
		}
	}
}
