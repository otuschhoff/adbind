package domainsid

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

type searchFunc func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (f searchFunc) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) { return f(r) }

func TestSIDQueryContracts(t *testing.T) {
	raw := string([]byte{1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 42, 0, 0, 0})
	for _, computer := range []bool{false, true} {
		get := func(d *DomainSID) (string, error) {
			if computer {
				return d.GetComputerSID("host*(test)")
			}
			return d.GetDomainSID()
		}
		cause := errors.New("SID transport failure")
		d := NewDomainSID(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return nil, cause }), "DC=test")
		if _, err := get(d); !errors.Is(err, cause) {
			t.Fatalf("computer=%v lost cause: %v", computer, err)
		}
		for _, result := range []*ldap.SearchResult{
			nil,
			{},
			{Entries: []*ldap.Entry{nil}},
			{Entries: []*ldap.Entry{ldap.NewEntry("DC=test", nil)}},
			{Entries: []*ldap.Entry{ldap.NewEntry("DC=test", map[string][]string{"objectSid": {"bad"}})}},
			{Entries: []*ldap.Entry{ldap.NewEntry("DC=test", map[string][]string{"objectSid": {raw, raw}})}},
			{Entries: []*ldap.Entry{ldap.NewEntry("DC=one", nil), ldap.NewEntry("DC=two", nil)}},
		} {
			d := NewDomainSID(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return result, nil }), "DC=test")
			if sid, err := get(d); sid != "" || err == nil {
				t.Fatalf("computer=%v invalid SID accepted: %q %v", computer, sid, err)
			}
		}
		d = NewDomainSID(searchFunc(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
			scope, filter := ldap.ScopeBaseObject, "(objectClass=*)"
			if computer {
				scope, filter = ldap.ScopeWholeSubtree, "(&(objectClass=computer)(sAMAccountName=HOST\\2a\\28TEST\\29$))"
			}
			if r.BaseDN != "DC=test" || r.Scope != scope || r.Filter != filter || len(r.Attributes) != 1 || r.Attributes[0] != "objectSid" {
				t.Errorf("SID request: %+v", r)
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("DC=test", map[string][]string{"objectSid": {raw}})}}, nil
		}), "DC=test")
		if sid, err := get(d); err != nil || sid != "S-1-5-21-42" {
			t.Fatalf("computer=%v SID=%q %v", computer, sid, err)
		}
		d = NewDomainSID(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			t.Fatal("invalid configuration searched")
			return nil, nil
		}), "")
		if _, err := get(d); err == nil {
			t.Fatal("missing base DN accepted")
		}
	}
	d := NewDomainSID(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Fatal("empty hostname searched")
		return nil, nil
	}), "DC=test")
	if _, err := d.GetComputerSID(""); err == nil {
		t.Fatal("empty hostname accepted")
	}
}
