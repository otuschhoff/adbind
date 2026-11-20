package sidlookup

import (
	"errors"
	"slices"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestTokenExpansionRequiresReferenceFreeReplies(t *testing.T) {
	const (
		target      = "S-1-5-42"
		group       = "S-1-5-43"
		sidField    = "objectSid"
		tokensField = "tokenGroups"
	)
	for _, tt := range []struct {
		name        string
		referenceAt int
		wantCalls   int
		wantField   string
	}{
		{name: "initial sid search", referenceAt: 1, wantCalls: 1, wantField: sidField},
		{name: "token groups base search", referenceAt: 2, wantCalls: 2, wantField: tokensField},
		{name: "reference-free", referenceAt: 0, wantCalls: 2, wantField: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			searcher := membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				entry := ldap.NewEntry("CN=alice,DC=test", map[string][]string{
					sidField: {target}, tokensField: {group},
				})
				result := &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}
				if calls == tt.referenceAt {
					result.Referrals = []string{"ldap://other.example.test"}
				}
				return result, nil
			})
			sids, err := NewLookup(searcher, "DC=test", "").GetUserSIDsBySID(target)
			if calls != tt.wantCalls {
				t.Errorf("searches = %d, want %d", calls, tt.wantCalls)
			}
			if tt.wantField == "" {
				if err != nil || !slices.Equal(sids, []string{target, group}) {
					t.Fatalf("memberships = %v, error = %v; want both SIDs", sids, err)
				}
				return
			}
			checkReferredMembershipResult(t, sids, err, tt.wantField)
		})
	}
}

func checkReferredMembershipResult(t *testing.T, sids []string, err error, field string) {
	t.Helper()
	if sids != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("memberships = %v, error = %v; want invalid mapping and no SIDs", sids, err)
	}
	var mapping *ldapattr.MappingError
	if !errors.As(err, &mapping) || mapping.Attribute != field {
		t.Errorf("mapping error = %v, want field %q", mapping, field)
	}
}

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

func TestAliasExpansionRequiresReferenceFreeReply(t *testing.T) {
	const (
		target    = "S-1-5-42"
		alias     = "S-1-5-43"
		sid       = "objectSid"
		groupType = "groupType"
	)
	for _, tt := range []struct {
		name        string
		hasEntry    bool
		hasReferral bool
		want        []string
	}{
		{name: "entry and reference", hasEntry: true, hasReferral: true, want: nil},
		{name: "reference only", hasEntry: false, hasReferral: true, want: nil},
		{name: "complete match", hasEntry: true, hasReferral: false, want: []string{alias}},
		{name: "complete empty", hasEntry: false, hasReferral: false, want: []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			searcher := membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				result := &ldap.SearchResult{Entries: nil, Referrals: nil, Controls: nil}
				if calls < 3 {
					result.Entries = []*ldap.Entry{ldap.NewEntry("CN=alice,DC=test", map[string][]string{
						sid: {target}, "tokenGroups": {alias},
					})}
					return result, nil
				}
				if tt.hasEntry {
					result.Entries = []*ldap.Entry{ldap.NewEntry("CN=alias,DC=test", map[string][]string{
						sid: {alias}, groupType: {"-2147483644"},
					})}
				}
				if tt.hasReferral {
					result.Referrals = []string{"ldap://other.example.test"}
				}
				return result, nil
			})
			values, err := NewLookup(searcher, "DC=test", "").GetUserAliasSIDsBySID(target)
			if calls != 3 {
				t.Errorf("searches = %d, want 3", calls)
			}
			if tt.hasReferral {
				checkReferredMembershipResult(t, values, err, sid)
				return
			}
			if err != nil || values == nil || !slices.Equal(values, tt.want) {
				t.Errorf("aliases = %v, error = %v; want non-nil %v", values, err, tt.want)
			}
		})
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
