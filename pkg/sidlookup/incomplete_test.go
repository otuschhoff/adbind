package sidlookup

import (
	"errors"
	"slices"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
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
			sids, err := NewLookup(nil, searcher, "DC=test", "").GetUserSIDsBySID(target)
			if calls != tt.wantCalls {
				t.Errorf("searches = %d, want %d", calls, tt.wantCalls)
			}
			if tt.wantField == "" {
				if err != nil || !slices.Equal(sids, []string{target, group}) {
					t.Fatalf("memberships = %v, error = %v; want both SIDs", sids, err)
				}
				return
			}
			checkInvalidMembershipResult(t, sids, err, tt.wantField)
		})
	}
}

func checkInvalidMembershipResult(t *testing.T, sids []string, err error, field string) {
	t.Helper()
	if sids != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("memberships = %v, error = %v; want invalid mapping and no SIDs", sids, err)
	}
	var mapping *ldapattr.MappingError
	if !errors.As(err, &mapping) || mapping.Attribute != field {
		t.Errorf("mapping error = %v, want field %q", mapping, field)
	}
}

func TestTokenExpansionRejectsRangedObjectSID(t *testing.T) {
	t.Parallel()
	const (
		target    = "S-1-5-42"
		objectSID = "objectSid"
		tokenAttr = "tokenGroups"
		groupSID  = "S-1-5-43"
	)
	for _, tt := range []struct {
		name  string
		stage int
		plain bool
	}{
		{name: "initial search with plain SID", stage: 1, plain: true},
		{name: "initial search with ranged SID only", stage: 1, plain: false},
		{name: "token base search with plain SID", stage: 2, plain: true},
		{name: "token base search with ranged SID only", stage: 2, plain: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			searcher := membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				attrs := map[string][]string{objectSID: {target}, tokenAttr: {groupSID}}
				if calls == tt.stage {
					attrs["OBJECTSID;range=0-0"] = []string{target}
					if !tt.plain {
						delete(attrs, objectSID)
					}
				}
				entry := ldap.NewEntry("CN=alice,DC=test", attrs)
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}, nil
			})
			sids, err := NewLookup(nil, searcher, "DC=test", "").GetUserSIDsBySID(target)
			if calls != tt.stage {
				t.Errorf("searches = %d, want %d", calls, tt.stage)
			}
			checkInvalidMembershipResult(t, sids, err, objectSID)
		})
	}
}

func TestTokenExpansionRefusesRangesAndPreservesEmptySets(t *testing.T) {
	for _, attribute := range []string{"", "tokenGroups;range=0-1499", "TOKENGROUPS;range=1500-*", "tokenGroups"} {
		calls := 0
		lookup := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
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

func TestTokenExpansionValidatesTokenAttributeCardinality(t *testing.T) {
	t.Parallel()
	const (
		target    = "S-1-5-42"
		tokenAttr = "tokenGroups"
		firstSID  = "S-1-5-43"
		secondSID = "S-1-5-44"
	)
	for _, tt := range []struct {
		name     string
		repeated string
	}{
		{name: "one multivalued attribute", repeated: ""},
		{name: "same spelling", repeated: tokenAttr},
		{name: "case variant", repeated: "TOKENGROUPS"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			searcher := membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				entry := ldap.NewEntry("CN=alice,DC=test", map[string][]string{"objectSid": {target}})
				if calls == 2 {
					if tt.repeated == "" {
						entry.Attributes = append(entry.Attributes, ldap.NewEntryAttribute(tokenAttr, []string{firstSID, secondSID}))
					} else {
						entry.Attributes = append(entry.Attributes,
							ldap.NewEntryAttribute(tokenAttr, []string{firstSID}),
							ldap.NewEntryAttribute(tt.repeated, []string{secondSID}),
						)
					}
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}, nil
			})
			sids, err := NewLookup(nil, searcher, "DC=test", "").GetUserSIDsBySID(target)
			if calls != 2 {
				t.Errorf("searches = %d, want 2", calls)
			}
			if tt.repeated == "" {
				if err != nil || !slices.Equal(sids, []string{target, firstSID, secondSID}) {
					t.Errorf("memberships = %v, error = %v; want the target and both group SIDs", sids, err)
				}
				return
			}
			checkInvalidMembershipResult(t, sids, err, tokenAttr)
		})
	}
}

func TestTokenDNFallbackRangeValidation(t *testing.T) {
	t.Parallel()
	const (
		target = "S-1-5-42"
		dn     = "CN=alice,DC=test"
		dnAttr = "distinguishedName"
	)
	for _, tt := range []struct {
		name         string
		plain        bool
		hasEntryDN   bool
		wantSearches int
	}{
		{name: "ranged DN only", plain: false, hasEntryDN: false, wantSearches: 1},
		{name: "ranged DN alongside plain DN", plain: true, hasEntryDN: false, wantSearches: 1},
		{name: "entry DN takes precedence", plain: false, hasEntryDN: true, wantSearches: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			searcher := membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				attrs := map[string][]string{"objectSid": {target}}
				entryDN := dn
				if calls == 1 {
					if !tt.hasEntryDN {
						entryDN = ""
					}
					attrs["DISTINGUISHEDNAME;range=0-0"] = []string{dn}
					if tt.plain {
						attrs[dnAttr] = []string{dn}
					}
				}
				entry := ldap.NewEntry(entryDN, attrs)
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}, nil
			})
			sids, err := NewLookup(nil, searcher, "DC=test", "").GetUserSIDsBySID(target)
			if calls != tt.wantSearches {
				t.Errorf("searches = %d, want %d", calls, tt.wantSearches)
			}
			if tt.hasEntryDN {
				if err != nil || !slices.Equal(sids, []string{target}) {
					t.Errorf("memberships = %v, error = %v; want the target SID", sids, err)
				}
				return
			}
			checkInvalidMembershipResult(t, sids, err, dnAttr)
		})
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
			values, err := NewLookup(nil, searcher, "DC=test", "").GetUserAliasSIDsBySID(target)
			if calls != 3 {
				t.Errorf("searches = %d, want 3", calls)
			}
			if tt.hasReferral {
				checkInvalidMembershipResult(t, values, err, sid)
				return
			}
			if err != nil || values == nil || !slices.Equal(values, tt.want) {
				t.Errorf("aliases = %v, error = %v; want non-nil %v", values, err, tt.want)
			}
		})
	}
}

func TestAliasExpansionRejectsIncompleteAttributes(t *testing.T) {
	t.Parallel()
	const (
		first          = "S-1-5-43"
		second         = "S-1-5-44"
		kind           = "-2147483644"
		groupType      = "groupType"
		upperGroupType = "GROUPTYPE"
		objectSID      = "objectSid"
		rangedSID      = "OBJECTSID;range=0-0"
	)
	for _, tt := range []struct {
		name      string
		attrs     map[string][]string
		attribute string
		want      error
	}{
		{
			name:      "ranged group type",
			attrs:     map[string][]string{objectSID: {second}, upperGroupType + ";range=0-0": {kind}},
			attribute: groupType,
			want:      ldapattr.ErrInvalidMapping,
		},
		{
			name:      "multiple group type values",
			attrs:     map[string][]string{objectSID: {second}, groupType: {kind, "4"}},
			attribute: groupType,
			want:      ldapattr.ErrAmbiguousMapping,
		},
		{
			name:      "case variant group type attributes",
			attrs:     map[string][]string{objectSID: {second}, groupType: {kind}, upperGroupType: {"4"}},
			attribute: groupType,
			want:      ldapattr.ErrAmbiguousMapping,
		},
		{
			name:      "ranged SID alone",
			attrs:     map[string][]string{groupType: {kind}, rangedSID: {second}},
			attribute: objectSID,
			want:      ldapattr.ErrInvalidMapping,
		},
		{
			name:      "ranged SID alongside plain SID",
			attrs:     map[string][]string{groupType: {kind}, objectSID: {second}, rangedSID: {first}},
			attribute: objectSID,
			want:      ldapattr.ErrInvalidMapping,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			checkIncompleteAliasReply(t, tt.attrs, tt.attribute, tt.want)
		})
	}
}

func checkIncompleteAliasReply(t *testing.T, attrs map[string][]string, attribute string, want error) {
	t.Helper()
	const (
		target    = "S-1-5-42"
		first     = "S-1-5-43"
		second    = "S-1-5-44"
		objectSID = "objectSid"
		groupType = "groupType"
	)
	user := ldap.NewEntry("CN=alice,DC=test", map[string][]string{
		objectSID: {target}, "tokenGroups": {first, second},
	})
	good := ldap.NewEntry("CN=first,DC=test", map[string][]string{objectSID: {first}, groupType: {"-2147483644"}})
	bad := ldap.NewEntry("CN=second,DC=test", attrs)
	calls := 0
	searcher := membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		calls++
		switch calls {
		case 1, 2:
			return &ldap.SearchResult{Entries: []*ldap.Entry{user}, Referrals: nil, Controls: nil}, nil
		case 3:
			return &ldap.SearchResult{Entries: []*ldap.Entry{good, bad}, Referrals: nil, Controls: nil}, nil
		default:
			t.Fatalf("unexpected search %d", calls)
			return nil, errors.New("unexpected search")
		}
	})
	aliases, err := NewLookup(nil, searcher, "DC=test", "").GetUserAliasSIDsBySID(target)
	if calls != 3 {
		t.Errorf("searches = %d, want 3", calls)
	}
	mapping, ok := errors.AsType[*ldapattr.MappingError](err)
	if aliases != nil || !errors.Is(err, want) || !ok || mapping.Attribute != attribute {
		t.Errorf("aliases = %v, error = %v; want nil aliases and %s: %v", aliases, err, attribute, want)
	}
}

func TestSupplementaryGroupsRefuseRangeFragments(t *testing.T) {
	t.Parallel()
	const memberOf = "memberOf"
	for _, attribute := range []string{memberOf + ";range=0-1499", "MEMBEROF;binary;RANGE=0-1499"} {
		t.Run(attribute, func(t *testing.T) {
			t.Parallel()
			calls := 0
			lookup := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				entry := ldap.NewEntry("CN=alice,DC=test", map[string][]string{attribute: {"CN=extra,DC=test"}})
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Controls: nil, Referrals: nil}, nil
			}), "DC=test", "")
			values, err := lookup.GetUserGroups("alice")
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if values != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) || !ok || mapping.Attribute != memberOf {
				t.Errorf("memberships = %v, error = %v; want nil memberships and invalid memberOf", values, err)
			}
			if calls != 1 {
				t.Errorf("searches = %d, want 1", calls)
			}
		})
	}
}

func TestSupplementaryGroupsRejectRepeatedMemberOf(t *testing.T) {
	t.Parallel()
	const memberOf = "memberOf"
	for _, attribute := range []string{memberOf, "MEMBEROF"} {
		t.Run(attribute, func(t *testing.T) {
			t.Parallel()
			calls := 0
			lookup := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				entry := ldap.NewEntry("CN=alice,DC=test", map[string][]string{memberOf: nil})
				entry.Attributes = append(entry.Attributes,
					ldap.NewEntryAttribute(attribute, []string{"CN=extra,DC=test"}),
				)
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Controls: nil, Referrals: nil}, nil
			}), "DC=test", "")
			gids, err := lookup.GetUserGroups("alice")
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if gids != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) || !ok || mapping.Attribute != memberOf {
				t.Errorf("GIDs = %v, error = %v; want nil GIDs and invalid memberOf", gids, err)
			}
			if calls != 1 {
				t.Errorf("searches = %d, want 1", calls)
			}
		})
	}
}
