package domaininfo

import (
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

type searchFunc func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (f searchFunc) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) { return f(r) }

func TestMetadataSearchContracts(t *testing.T) {
	root := ldap.NewEntry("", map[string][]string{
		"defaultNamingContext": {"DC=example,DC=test"}, "configurationNamingContext": {"CN=Configuration,DC=example,DC=test"},
		"rootDomainNamingContext": {"DC=example,DC=test"},
	})
	for _, test := range []struct {
		name string
		get  func(*DomainInfo) error
	}{
		{"root", func(d *DomainInfo) error { _, err := d.GetRootDSE([]string{"defaultNamingContext"}); return err }},
		{"netbios", func(d *DomainInfo) error { _, err := d.GetNetBIOSName(); return err }},
		{"guid", func(d *DomainInfo) error { _, err := d.GetDomainGUID(""); return err }},
		{"forest", func(d *DomainInfo) error { _, err := d.GetForestName(); return err }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cause := errors.New("synthetic transport failure")
			d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return nil, cause }), "DC=example,DC=test")
			if err := test.get(d); !errors.Is(err, cause) {
				t.Fatalf("search lost cause: %v", err)
			}
			for _, result := range []*ldap.SearchResult{nil, {}, {Entries: []*ldap.Entry{nil}}, {Entries: []*ldap.Entry{root, root}}} {
				d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return result, nil }), "DC=example,DC=test")
				if err := test.get(d); err == nil {
					t.Fatalf("invalid or ambiguous result accepted: %+v", result)
				}
			}
		})
	}
}

func TestMetadataValidRequestsAndValues(t *testing.T) {
	rawGUID := string([]byte{0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	for _, override := range []string{"", "DC=child,DC=test"} {
		t.Run("guid/"+override, func(t *testing.T) {
			base := "DC=example,DC=test"
			if override != "" {
				base = override
			}
			d := NewDomainInfo(searchFunc(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
				if r.BaseDN != base || r.Scope != ldap.ScopeBaseObject || r.Filter != "(objectClass=*)" || !reflect.DeepEqual(r.Attributes, []string{"objectGUID"}) {
					t.Errorf("GUID request: %+v", r)
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(base, map[string][]string{"objectGUID": {rawGUID}})}}, nil
			}), "DC=example,DC=test")
			if value, err := d.GetDomainGUID(override); err != nil || value != "00112233-4455-6677-8899-aabbccddeeff" {
				t.Fatalf("GUID = %q, %v", value, err)
			}
		})
	}
	calls := 0
	d := NewDomainInfo(searchFunc(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
		calls++
		if calls == 1 {
			if r.BaseDN != "" || r.Scope != ldap.ScopeBaseObject || !reflect.DeepEqual(r.Attributes, []string{"defaultNamingContext", "configurationNamingContext"}) {
				t.Errorf("rootDSE request: %+v", r)
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
				"defaultNamingContext": {"DC=ex*(ample),DC=test"}, "configurationNamingContext": {"CN=Configuration,DC=test"},
			})}}, nil
		}
		if r.BaseDN != "CN=Partitions,CN=Configuration,DC=test" || r.Scope != ldap.ScopeSingleLevel ||
			r.Filter != "(&(objectClass=crossRef)(nCName=DC=ex\\2a\\28ample\\29,DC=test))" || !reflect.DeepEqual(r.Attributes, []string{"nETBIOSName"}) {
			t.Errorf("partitions request: %+v", r)
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=crossRef", map[string][]string{"nETBIOSName": {"EXAMPLE"}})}}, nil
	}), "")
	if value, err := d.GetNetBIOSName(); err != nil || value != "EXAMPLE" || calls != 2 {
		t.Fatalf("NetBIOS = %q, %v, calls=%d", value, err, calls)
	}
	d = NewDomainInfo(searchFunc(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if !reflect.DeepEqual(r.Attributes, []string{"rootDomainNamingContext"}) {
			t.Errorf("forest attributes: %v", r.Attributes)
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"rootDomainNamingContext": {"DC=Example,DC=test"}})}}, nil
	}), "")
	if value, err := d.GetForestName(); err != nil || value != "Example.test" {
		t.Fatalf("forest = %q, %v", value, err)
	}
}

func TestMetadataRejectsMissingMalformedAndMultivaluedAttributes(t *testing.T) {
	for _, attrs := range []map[string][]string{
		{}, {"objectGUID": {"short"}}, {"objectGUID": {string(make([]byte, 16)), string(make([]byte, 16))}},
	} {
		d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("DC=test", attrs)}}, nil
		}), "DC=test")
		if value, err := d.GetDomainGUID(""); value != "" || err == nil {
			t.Fatalf("malformed GUID accepted: %q %v", value, err)
		}
	}
	for _, attrs := range []map[string][]string{
		{},
		{"rootDomainNamingContext": {"not a DN,DC=test"}},
		{"rootDomainNamingContext": {"DC=one", "DC=two"}},
		{"defaultNamingContext": {"DC=test"}},
		{"defaultNamingContext": {"DC=one", "DC=two"}, "configurationNamingContext": {"CN=Configuration,DC=test"}},
	} {
		d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", attrs)}}, nil
		}), "")
		if _, err := d.GetForestName(); err == nil {
			t.Fatal("invalid forest metadata accepted")
		}
		if _, err := d.GetNetBIOSName(); err == nil {
			t.Fatal("invalid naming contexts accepted")
		}
	}
	d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Fatal("unconfigured base DN searched")
		return nil, nil
	}), "")
	if _, err := d.GetDomainGUID(""); err == nil {
		t.Fatal("missing base DN accepted")
	}
}

func TestNetBIOSPartitionsFailures(t *testing.T) {
	cause := errors.New("partitions unavailable")
	for _, result := range []*ldap.SearchResult{
		nil,
		{},
		{Entries: []*ldap.Entry{nil}},
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=ref", nil)}},
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=ref", map[string][]string{"nETBIOSName": {"A", "B"}})}},
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=one", nil), ldap.NewEntry("CN=two", nil)}},
	} {
		calls := 0
		d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			calls++
			if calls == 1 {
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
					"defaultNamingContext": {"DC=test"}, "configurationNamingContext": {"CN=Configuration,DC=test"},
				})}}, nil
			}
			return result, nil
		}), "")
		if value, err := d.GetNetBIOSName(); value != "" || err == nil {
			t.Fatalf("invalid crossRef accepted: %q %v", value, err)
		}
	}
	calls := 0
	d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		calls++
		if calls == 1 {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
				"defaultNamingContext": {"DC=test"}, "configurationNamingContext": {"CN=Configuration,DC=test"},
			})}}, nil
		}
		return nil, cause
	}), "")
	if _, err := d.GetNetBIOSName(); !errors.Is(err, cause) {
		t.Fatalf("partitions lost cause: %v", err)
	}
}

func TestMetadataPreservesMappingErrors(t *testing.T) {
	t.Parallel()
	validRoot := ldap.NewEntry("", map[string][]string{
		"defaultNamingContext":       {"DC=test"},
		"configurationNamingContext": {"CN=Configuration,DC=test"},
	})
	emptyEntry := ldap.NewEntry("", nil)
	for _, tc := range []struct {
		name, attribute string
		kind            error
		query           func(*DomainInfo) (string, error)
		entries         []*ldap.Entry
	}{
		{
			name: "default context", attribute: "defaultNamingContext", kind: ldapattr.ErrMissingMapping,
			query: (*DomainInfo).GetNetBIOSName, entries: []*ldap.Entry{emptyEntry},
		},
		{
			name: "configuration context", attribute: "configurationNamingContext", kind: ldapattr.ErrMissingMapping,
			query: (*DomainInfo).GetNetBIOSName, entries: []*ldap.Entry{
				ldap.NewEntry("", map[string][]string{"defaultNamingContext": {"DC=test"}}),
			},
		},
		{
			name: "missing cross reference", attribute: "crossRef", kind: ldapattr.ErrIdentityNotFound,
			query: (*DomainInfo).GetNetBIOSName, entries: []*ldap.Entry{validRoot, nil},
		},
		{
			name: "missing netbios name", attribute: "nETBIOSName", kind: ldapattr.ErrMissingMapping,
			query: (*DomainInfo).GetNetBIOSName, entries: []*ldap.Entry{validRoot, emptyEntry},
		},
		{
			name: "missing guid entry", attribute: "objectGUID", kind: ldapattr.ErrIdentityNotFound,
			query: func(d *DomainInfo) (string, error) { return d.GetDomainGUID("") }, entries: []*ldap.Entry{nil},
		},
		{
			name: "missing guid attribute", attribute: "objectGUID", kind: ldapattr.ErrMissingMapping,
			query: func(d *DomainInfo) (string, error) { return d.GetDomainGUID("") }, entries: []*ldap.Entry{emptyEntry},
		},
		{
			name: "forest context", attribute: "rootDomainNamingContext", kind: ldapattr.ErrMissingMapping,
			query: (*DomainInfo).GetForestName, entries: []*ldap.Entry{emptyEntry},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var calls int
			d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				if calls >= len(tc.entries) {
					t.Fatal("unexpected LDAP search")
				}
				entry := tc.entries[calls]
				calls++
				if entry == nil {
					return &ldap.SearchResult{}, nil
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
			}), "DC=test")
			value, err := tc.query(d)
			if value != "" || calls != len(tc.entries) || !errors.Is(err, tc.kind) {
				t.Fatalf("got value %q, %d searches, error %v; want no value, %d searches, cause %v",
					value, calls, err, len(tc.entries), tc.kind)
			}
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if !ok || mapping.Attribute != tc.attribute {
				t.Fatalf("mapping error = %v; want attribute %q", mapping, tc.attribute)
			}
		})
	}
}

func TestDNConversions(t *testing.T) {
	for _, test := range []struct{ dn, domain string }{
		{"", ""},
		{"DC=Example, dc=test", "Example.test"},
		{"CN=Users,DC=example,DC=test", "example.test"},
		{`DC=ex\,ample,DC=test`, "ex,ample.test"},
		{"not a DN,DC=test", ""},
		{"CN=Users", ""},
	} {
		if got := DNToDomain(test.dn); got != test.domain {
			t.Errorf("DNToDomain(%q) = %q, want %q", test.dn, got, test.domain)
		}
	}
	if got := DomainToBaseDN("example.test"); got != "DC=example,DC=test" {
		t.Fatal(got)
	}
	if got := DomainToBaseDN("ex,ample.test"); got != `DC=ex\,ample,DC=test` {
		t.Fatal("DNS component escaped out of its DN value:", got)
	}
	d := NewDomainInfo(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"rootDomainNamingContext": {"CN=Users"}})}}, nil
	}), "")
	if value, err := d.GetForestName(); value != "" || err == nil {
		t.Fatal("non-domain naming context became a forest")
	}
}
