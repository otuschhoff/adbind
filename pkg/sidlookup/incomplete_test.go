package sidlookup

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestTokenExpansionRefusesRangesAndPreservesEmptySets(t *testing.T) {
	for _, attribute := range []string{"", "tokenGroups;range=0-1499", "TOKENGROUPS;range=1500-*", "tokenGroups"} {
		calls := 0
		lookup := NewLookup(membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			calls++
			attrs := map[string][]string{"objectSid": {"S-1-5-42"}}
			if calls == 2 && attribute != "" {
				attrs[attribute] = nil
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=alice,DC=test", attrs)}}, nil
		}), "DC=test", "")
		values, err := lookup.GetUserSIDsBySID("S-1-5-42")
		if attribute == "" || attribute == "tokenGroups" {
			if err != nil || len(values) != 1 || values[0] != "S-1-5-42" {
				t.Fatalf("established empty-token semantics rejected: %v %v", values, err)
			}
		} else if values != nil || err == nil || (!errors.Is(err, ldapattr.ErrMissingMapping) && !errors.Is(err, ldapattr.ErrInvalidMapping)) {
			t.Fatalf("incomplete tokens became user-only success: %v %v", values, err)
		}
	}
}

func TestSupplementaryGroupsRefuseRangeFragments(t *testing.T) {
	lookup := NewLookup(membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=alice,DC=test", map[string][]string{
			"memberOf;range=0-1499": {"CN=extra,DC=test"},
		})}}, nil
	}), "DC=test", "")
	if values, err := lookup.GetUserGroups("alice"); values != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("ranged memberships became empty success: %v %v", values, err)
	}
}
