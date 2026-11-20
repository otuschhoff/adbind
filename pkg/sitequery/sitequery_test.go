package sitequery

import (
	"errors"
	"reflect"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/sitedetect"
)

type searchFunc func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (f searchFunc) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) { return f(r) }

func TestSiteAndSubnetQueryFailures(t *testing.T) {
	for _, subnet := range []bool{false, true} {
		for _, stage := range []string{"root", "context-missing", "context-ambiguous", "transport", "nil", "nil-entry"} {
			cause := errors.New("configuration partition unavailable")
			calls := 0
			q := NewSiteQuery(searchFunc(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				if stage == "root" || calls == 2 && stage == "transport" {
					return nil, cause
				}
				if calls == 1 {
					values := []string{"CN=Configuration,DC=test"}
					if stage == "context-missing" {
						values = nil
					} else if stage == "context-ambiguous" {
						values = append(values, "CN=Other,DC=test")
					}
					return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"configurationNamingContext": values})}}, nil
				}
				if stage == "nil" {
					return nil, nil
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=partial", nil), nil}}, nil
			}), "DC=test")
			var err error
			if subnet {
				var values []sitedetect.SiteSubnet
				values, err = q.ListSiteSubnets()
				if values != nil {
					t.Fatal("failed subnet query returned partial output")
				}
			} else {
				var values []string
				values, err = q.ListSites()
				if values != nil {
					t.Fatal("failed site query returned partial output")
				}
			}
			if err == nil || ((stage == "root" || stage == "transport") && !errors.Is(err, cause)) ||
				(stage == "nil" || stage == "nil-entry") && !errors.Is(err, ldapattr.ErrInvalidMapping) {
				t.Fatalf("subnet=%v stage=%s: cause lost or malformed result accepted: %v", subnet, stage, err)
			}
		}
	}
}

func TestSiteAndSubnetQueryValidControls(t *testing.T) {
	for _, empty := range []bool{false, true} {
		q := NewSiteQuery(searchFunc(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if r.BaseDN == "" {
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"configurationNamingContext": {"CN=Configuration,DC=test"}})}}, nil
			}
			if r.Scope != ldap.ScopeSingleLevel {
				t.Errorf("configuration query scope = %d", r.Scope)
			}
			if empty {
				return &ldap.SearchResult{}, nil
			}
			switch r.BaseDN {
			case "CN=Sites,CN=Configuration,DC=test":
				if r.Filter != "(objectClass=site)" || !reflect.DeepEqual(r.Attributes, []string{"cn"}) {
					t.Errorf("site request: %+v", r)
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{
					ldap.NewEntry("CN=Site-A", map[string][]string{"CN": {"Site-A"}}), ldap.NewEntry("CN=ignored", nil),
				}}, nil
			case "CN=Subnets,CN=Sites,CN=Configuration,DC=test":
				if r.Filter != "(objectClass=subnet)" || !reflect.DeepEqual(r.Attributes, []string{"cn", "siteObject"}) {
					t.Errorf("subnet request: %+v", r)
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=subnet", map[string][]string{
					"CN": {"192.0.2.0/24"}, "SITEOBJECT": {"CN=Site-A,CN=Sites,CN=Configuration,DC=test"},
				})}}, nil
			default:
				t.Errorf("unexpected query: %+v", r)
				return nil, errors.New("unexpected query")
			}
		}), "DC=test")
		sites, err := q.ListSites()
		if err != nil || len(sites) != map[bool]int{false: 1, true: 0}[empty] || !empty && sites[0] != "Site-A" {
			t.Fatalf("sites = %v %v", sites, err)
		}
		subnets, err := q.ListSiteSubnets()
		if err != nil || len(subnets) != len(sites) {
			t.Fatalf("subnets = %v %v", subnets, err)
		}
	}
}
