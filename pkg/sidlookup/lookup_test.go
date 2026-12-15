package sidlookup

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

type membershipSearcher func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (s membershipSearcher) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s(req)
}

func TestMembershipMappingStrictValuesAndSignedness(t *testing.T) {
	for _, groupType := range []string{"-2147483646", "2147483650"} {
		for _, values := range [][]string{nil, {"bad"}, {"0"}, {"4294967295"}, {"65536", "65537"}, {"65536"}} {
			t.Run(fmt.Sprintf("%s/%v", groupType, values), func(t *testing.T) {
				group := ldap.NewEntry("CN=devs,DC=example,DC=test", map[string][]string{"gidNumber": values, "groupType": {groupType}})
				user := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"memberOf": {group.DN, group.DN}})
				lookup := NewLookup(nil, membershipSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
					if strings.Contains(req.Filter, "sAMAccountName") {
						return &ldap.SearchResult{Entries: []*ldap.Entry{user}}, nil
					}
					return &ldap.SearchResult{Entries: []*ldap.Entry{group}}, nil
				}), "DC=example,DC=test", "")
				gids, err := lookup.GetUserGroups("alice")
				switch {
				case len(values) == 0:
					if err != nil || len(gids) != 0 {
						t.Fatalf("non-POSIX membership not excluded: %v %v", gids, err)
					}
				case len(values) == 1 && values[0] == "65536":
					if err != nil || len(gids) != 1 || gids[0] != 65536 {
						t.Fatalf("valid membership not deduplicated: %v %v", gids, err)
					}
				default:
					if err == nil || gids != nil {
						t.Fatalf("invalid membership returned partial IDs: %v %v", gids, err)
					}
				}
			})
		}
	}
}

func TestMembershipRejectsDuplicateGIDsAndPreservesSearchFailures(t *testing.T) {
	group := ldap.NewEntry("CN=devs,DC=example,DC=test", map[string][]string{"gidNumber": {"65536"}, "groupType": {"-2147483646"}})
	other := ldap.NewEntry("CN=ops,DC=example,DC=test", map[string][]string{"gidNumber": {"65536"}, "groupType": {"-2147483646"}})
	user := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"memberOf": {group.DN, other.DN}})
	cause := errors.New("directory unavailable")
	for _, failure := range []string{"duplicate", "membership-search", "reverse-search"} {
		lookup := NewLookup(nil, membershipSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if strings.Contains(req.Filter, "sAMAccountName") {
				return &ldap.SearchResult{Entries: []*ldap.Entry{user}}, nil
			}
			if strings.Contains(req.Filter, "distinguishedName") {
				if failure == "membership-search" {
					return nil, cause
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{group}}, nil
			}
			if failure == "reverse-search" {
				return nil, cause
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{group, other}}, nil
		}), "DC=example,DC=test", "")
		gids, err := lookup.GetUserGroups("alice")
		want := cause
		if failure == "duplicate" {
			want = ldapattr.ErrAmbiguousMapping
		}
		if gids != nil || !errors.Is(err, want) {
			t.Fatalf("%s returned partial success or lost cause: %v %v", failure, gids, err)
		}
	}
}

func TestSupplementaryGroupReplyMustMatchMemberDN(t *testing.T) {
	const memberDN = `CN=ops\, west,DC=example,DC=test`
	for _, tt := range []struct {
		name      string
		replyDN   string
		wantErr   error
		wantCalls int
	}{
		{name: "different group", replyDN: "CN=other,DC=example,DC=test", wantErr: ldapattr.ErrInvalidMapping, wantCalls: 2},
		{name: "empty group dn", replyDN: "", wantErr: ldapattr.ErrInvalidMapping, wantCalls: 2},
		{name: "equivalent group dn", replyDN: `cn=OPS\2c WEST,dc=EXAMPLE,dc=TEST`, wantErr: nil, wantCalls: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			searcher := membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				entry := ldap.NewEntry(tt.replyDN, map[string][]string{
					"gidNumber": {"65536"}, "groupType": {"-2147483646"},
				})
				if calls == 1 {
					entry = ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"memberOf": {memberDN}})
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}, nil
			})
			gids, err := NewLookup(nil, searcher, "DC=example,DC=test", "").GetUserGroups("alice")
			if calls != tt.wantCalls {
				t.Errorf("searches = %d, want %d", calls, tt.wantCalls)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("groups = %v, error = %v; want error %v", gids, err, tt.wantErr)
			}
			if tt.wantErr != nil {
				if gids != nil {
					t.Errorf("failed lookup returned groups: %v", gids)
				}
				return
			}
			if len(gids) != 1 || gids[0] != 65536 {
				t.Errorf("groups = %v, want [65536]", gids)
			}
		})
	}
}

func TestSupplementaryGroupsRejectInvalidMemberDNBeforeSearch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		dn   string
	}{
		{name: "malformed", dn: `CN=ops\`},
		{name: "empty member dn", dn: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			user := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"memberOf": {tt.dn}})
			calls := 0
			searcher := membershipSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				if req.Filter == "(&(objectClass=user)(sAMAccountName=alice))" {
					return &ldap.SearchResult{Entries: []*ldap.Entry{user}, Referrals: nil, Controls: nil}, nil
				}
				return &ldap.SearchResult{Entries: nil, Referrals: nil, Controls: nil}, nil
			})
			gids, err := NewLookup(nil, searcher, "DC=example,DC=test", "").GetUserGroups("alice")
			if calls != 1 {
				t.Errorf("searches = %d, want only the initial user search", calls)
			}
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if gids != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) || !ok || mapping.Attribute != "memberOf" {
				t.Errorf("groups = %v, error = %v; want nil groups and invalid memberOf mapping", gids, err)
			}
		})
	}
}

func TestSupplementaryGroupsRejectRangedGroupAttributes(t *testing.T) {
	t.Parallel()
	const groupDN = "CN=ops,DC=example,DC=test"
	for _, tt := range []struct {
		attribute   string
		description string
		value       string
	}{
		{attribute: "groupType", description: "GROUPTYPE;RANGE=0-0", value: "-2147483646"},
		{attribute: "gidNumber", description: "gidNumber;range=0-0", value: "65536"},
	} {
		t.Run(tt.attribute, func(t *testing.T) {
			t.Parallel()
			user := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"memberOf": {groupDN}})
			attrs := map[string][]string{"groupType": {"-2147483646"}, "gidNumber": {"65536"}}
			delete(attrs, tt.attribute)
			attrs[tt.description] = []string{tt.value}
			group := ldap.NewEntry(groupDN, attrs)
			calls := 0
			searcher := membershipSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				var entry *ldap.Entry
				switch req.Filter {
				case "(&(objectClass=user)(sAMAccountName=alice))":
					entry = user
				case "(distinguishedName=" + groupDN + ")":
					entry = group
				default:
					t.Fatalf("unexpected search: %s", req.Filter)
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}, nil
			})
			gids, err := NewLookup(nil, searcher, "DC=example,DC=test", "").GetUserGroups("alice")
			if calls != 2 {
				t.Errorf("searches = %d, want 2", calls)
			}
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if gids != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) || !ok || mapping.Attribute != tt.attribute {
				t.Errorf("groups = %v, error = %v; want nil groups and invalid %s mapping", gids, err, tt.attribute)
			}
		})
	}
}

func TestSupplementaryGroupsRejectAmbiguousGroupType(t *testing.T) {
	t.Parallel()
	const (
		groupDN      = "CN=ops,DC=example,DC=test"
		security     = "-2147483646"
		distribution = "2"
	)
	for _, tt := range []struct {
		name  string
		types map[string][]string
	}{
		{name: "security value first", types: map[string][]string{"groupType": {security, distribution}}},
		{name: "distribution value first", types: map[string][]string{"groupType": {distribution, security}}},
		{name: "case variant attribute", types: map[string][]string{"groupType": {security}, "GROUPTYPE": {distribution}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			user := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"memberOf": {groupDN}})
			group := ldap.NewEntry(groupDN, tt.types)
			group.Attributes = append(group.Attributes, ldap.NewEntryAttribute("gidNumber", []string{"65536"}))
			calls := 0
			searcher := membershipSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				var entry *ldap.Entry
				switch req.Filter {
				case "(&(objectClass=user)(sAMAccountName=alice))":
					entry = user
				case "(distinguishedName=" + groupDN + ")", "(&(objectClass=group)(gidNumber=65536))":
					entry = group
				default:
					t.Fatalf("unexpected search: %s", req.Filter)
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}, nil
			})
			gids, err := NewLookup(nil, searcher, "DC=example,DC=test", "").GetUserGroups("alice")
			if calls != 2 {
				t.Errorf("searches = %d, want 2", calls)
			}
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if gids != nil || !errors.Is(err, ldapattr.ErrAmbiguousMapping) || !ok || mapping.Attribute != "groupType" {
				t.Errorf("groups = %v, error = %v; want nil groups and ambiguous groupType mapping", gids, err)
			}
		})
	}
}

func TestSupplementaryGroupsRejectMalformedGroupType(t *testing.T) {
	t.Parallel()
	const groupDN = "CN=ops,DC=example,DC=test"
	for _, tt := range []struct {
		name string
		raw  string
	}{
		{name: "nondecimal", raw: "not-an-integer"},
		{name: "signed underflow", raw: "-2147483649"},
		{name: "unsigned overflow", raw: "4294967296"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			user := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"memberOf": {groupDN}})
			group := ldap.NewEntry(groupDN, map[string][]string{
				"groupType": {tt.raw},
				"gidNumber": {"65536"},
			})
			calls := 0
			searcher := membershipSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				var entry *ldap.Entry
				switch req.Filter {
				case "(&(objectClass=user)(sAMAccountName=alice))":
					entry = user
				case "(distinguishedName=" + groupDN + ")":
					entry = group
				default:
					t.Fatalf("unexpected search: %s", req.Filter)
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}, nil
			})
			gids, err := NewLookup(nil, searcher, "DC=example,DC=test", "").GetUserGroups("alice")
			if calls != 2 {
				t.Errorf("searches = %d, want 2", calls)
			}
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if gids != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) || !ok || mapping.Attribute != "groupType" {
				t.Errorf("groups = %v, error = %v; want nil groups and invalid groupType mapping", gids, err)
			}
		})
	}
}

func TestSupplementaryGroupsDeduplicateEquivalentMemberDNs(t *testing.T) {
	t.Parallel()
	const (
		firstDN  = `CN=ops\, west,DC=example,DC=test`
		secondDN = `cn=OPS\2c WEST,dc=EXAMPLE,dc=TEST`
		gid      = 65536
	)
	user := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"memberOf": {firstDN, secondDN}})
	group := ldap.NewEntry(firstDN, map[string][]string{
		"gidNumber": {"65536"}, "groupType": {"-2147483646"},
	})
	filters := []string{
		"(&(objectClass=user)(sAMAccountName=alice))",
		"(distinguishedName=" + ldap.EscapeFilter(firstDN) + ")",
		"(&(objectClass=group)(gidNumber=65536))",
		"(distinguishedName=" + ldap.EscapeFilter(secondDN) + ")",
	}
	entries := []*ldap.Entry{user, group, group, group}
	calls := 0
	searcher := membershipSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if calls >= len(filters) || req.Filter != filters[calls] {
			t.Fatalf("unexpected search %d: %s", calls+1, req.Filter)
		}
		entry := entries[calls]
		calls++
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}, nil
	})
	got, err := NewLookup(nil, searcher, "DC=example,DC=test", "").GetUserGroups("alice")
	if err != nil || len(got) != 1 || got[0] != gid {
		t.Errorf("groups = %v, error = %v; want [%d]", got, err, gid)
	}
	if calls != len(filters) {
		t.Errorf("searches = %d, want %d", calls, len(filters))
	}
}

type mockSearcher struct {
	results map[string]*ldap.SearchResult
}

func (m *mockSearcher) Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error) {
	key := fmt.Sprintf("%s|%d|%s", searchRequest.BaseDN, searchRequest.Scope, searchRequest.Filter)
	if result, ok := m.results[key]; ok {
		return result, nil
	}
	if result, ok := m.results[searchRequest.Filter]; ok {
		return result, nil
	}
	return &ldap.SearchResult{}, nil
}

func TestGetUserGroupsFiltersDistributionAndDeduplicates(t *testing.T) {
	baseDN := "DC=example,DC=com"
	username := "alice"

	secDN := "CN=sec,OU=Groups,DC=example,DC=com"
	distDN := "CN=dist,OU=Groups,DC=example,DC=com"
	sec2DN := "CN=sec2,OU=Groups,DC=example,DC=com"

	userFilter := fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username))
	secFilter := fmt.Sprintf("(distinguishedName=%s)", ldap.EscapeFilter(secDN))
	distFilter := fmt.Sprintf("(distinguishedName=%s)", ldap.EscapeFilter(distDN))
	sec2Filter := fmt.Sprintf("(distinguishedName=%s)", ldap.EscapeFilter(sec2DN))

	searcher := &mockSearcher{
		results: map[string]*ldap.SearchResult{
			userFilter: {
				Entries: []*ldap.Entry{{
					DN: "CN=alice,OU=Users,DC=example,DC=com",
					Attributes: []*ldap.EntryAttribute{
						{Name: "memberOf", Values: []string{secDN, distDN, secDN, sec2DN}},
					},
				}},
			},
			secFilter: {
				Entries: []*ldap.Entry{{
					DN: secDN,
					Attributes: []*ldap.EntryAttribute{
						{Name: "gidNumber", Values: []string{"50004"}},
						{Name: "groupType", Values: []string{"-2147483646"}},
					},
				}},
			},
			distFilter: {
				Entries: []*ldap.Entry{{
					DN: distDN,
					Attributes: []*ldap.EntryAttribute{
						{Name: "gidNumber", Values: []string{"50001"}},
						{Name: "groupType", Values: []string{"2"}},
					},
				}},
			},
			sec2Filter: {
				Entries: []*ldap.Entry{{
					DN: sec2DN,
					Attributes: []*ldap.EntryAttribute{
						{Name: "gidNumber", Values: []string{"50006"}},
						{Name: "groupType", Values: []string{"-2147483644"}},
					},
				}},
			},
		},
	}
	searcher.results["(&(objectClass=group)(gidNumber=50004))"] = searcher.results[secFilter]
	searcher.results["(&(objectClass=group)(gidNumber=50006))"] = searcher.results[sec2Filter]

	lookup := NewLookup(nil, searcher, baseDN, "")
	gids, err := lookup.GetUserGroups(username)
	if err != nil {
		t.Fatalf("GetUserGroups returned error: %v", err)
	}

	if len(gids) != 2 {
		t.Fatalf("GetUserGroups len = %d, want 2 (%v)", len(gids), gids)
	}
	if gids[0] != 50004 || gids[1] != 50006 {
		t.Fatalf("GetUserGroups gids = %v, want [50004 50006]", gids)
	}
}

func TestGetUserSIDsBySIDUsesBaseDNTokenGroupsLookup(t *testing.T) {
	baseDN := "DC=example,DC=com"
	targetSID := "S-1-5-21-5-7-6-7507"
	userDN := "CN=user01,OU=Users,DC=example,DC=com"

	userFilter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(targetSID))
	userKey := fmt.Sprintf("%s|%d|%s", baseDN, ldap.ScopeWholeSubtree, userFilter)
	tokenKey := fmt.Sprintf("%s|%d|%s", userDN, ldap.ScopeBaseObject, "(objectClass=*)")

	searcher := &mockSearcher{
		results: map[string]*ldap.SearchResult{
			userKey: {
				Entries: []*ldap.Entry{{
					DN: userDN,
					Attributes: []*ldap.EntryAttribute{
						{Name: "objectSid", Values: []string{targetSID}},
					},
				}},
			},
			tokenKey: {
				Entries: []*ldap.Entry{{
					DN: userDN,
					Attributes: []*ldap.EntryAttribute{
						{Name: "objectSid", Values: []string{targetSID}},
						{Name: "tokenGroups", Values: []string{"S-1-5-21-5-7-6-513", "S-1-5-21-7-7-9-6000"}},
					},
				}},
			},
		},
	}

	lookup := NewLookup(nil, searcher, baseDN, "")
	sids, err := lookup.GetUserSIDsBySID(targetSID)
	if err != nil {
		t.Fatalf("GetUserSIDsBySID returned error: %v", err)
	}

	if len(sids) != 3 {
		t.Fatalf("GetUserSIDsBySID len = %d, want 3 (%v)", len(sids), sids)
	}
	if sids[0] != targetSID {
		t.Fatalf("GetUserSIDsBySID first SID = %q, want %q", sids[0], targetSID)
	}
	if sids[1] != "S-1-5-21-5-7-6-513" {
		t.Fatalf("GetUserSIDsBySID tokenGroups[0] = %q, want %q", sids[1], "S-1-5-21-5-7-6-513")
	}
	if sids[2] != "S-1-5-21-7-7-9-6000" {
		t.Fatalf("GetUserSIDsBySID tokenGroups[1] = %q, want %q", sids[2], "S-1-5-21-7-7-9-6000")
	}
}

func TestGetUserAliasSIDsBySIDFiltersDomainLocalSecurityGroups(t *testing.T) {
	baseDN := "DC=example,DC=com"
	targetSID := "S-1-5-21-5-7-6-7507"
	userDN := "CN=user01,OU=Users,DC=example,DC=com"
	aliasSID := "S-1-5-21-5-7-6-26265"
	globalSID := "S-1-5-21-5-7-6-513"

	userFilter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(targetSID))
	userKey := fmt.Sprintf("%s|%d|%s", baseDN, ldap.ScopeWholeSubtree, userFilter)
	tokenKey := fmt.Sprintf("%s|%d|%s", userDN, ldap.ScopeBaseObject, "(objectClass=*)")
	groupFilter := fmt.Sprintf("(&(objectClass=group)(|(objectSid=%s)(objectSid=%s)))", ldap.EscapeFilter(aliasSID), ldap.EscapeFilter(globalSID))
	groupKey := fmt.Sprintf("%s|%d|%s", baseDN, ldap.ScopeWholeSubtree, groupFilter)

	searcher := &mockSearcher{
		results: map[string]*ldap.SearchResult{
			userKey: {
				Entries: []*ldap.Entry{{
					DN: userDN,
					Attributes: []*ldap.EntryAttribute{
						{Name: "objectSid", Values: []string{targetSID}},
					},
				}},
			},
			tokenKey: {
				Entries: []*ldap.Entry{{
					DN: userDN,
					Attributes: []*ldap.EntryAttribute{
						{Name: "objectSid", Values: []string{targetSID}},
						{Name: "tokenGroups", Values: []string{aliasSID, globalSID}},
					},
				}},
			},
			groupKey: {
				Entries: []*ldap.Entry{
					{
						DN: "CN=AliasGroup,OU=Groups,DC=example,DC=com",
						Attributes: []*ldap.EntryAttribute{
							{Name: "objectSid", Values: []string{aliasSID}},
							{Name: "groupType", Values: []string{"-2147483644"}},
						},
					},
					{
						DN: "CN=GlobalGroup,OU=Groups,DC=example,DC=com",
						Attributes: []*ldap.EntryAttribute{
							{Name: "objectSid", Values: []string{globalSID}},
							{Name: "groupType", Values: []string{"-2147483646"}},
						},
					},
				},
			},
		},
	}

	lookup := NewLookup(nil, searcher, baseDN, "")
	aliases, err := lookup.GetUserAliasSIDsBySID(targetSID)
	if err != nil {
		t.Fatalf("GetUserAliasSIDsBySID returned error: %v", err)
	}

	if len(aliases) != 1 {
		t.Fatalf("GetUserAliasSIDsBySID len = %d, want 1 (%v)", len(aliases), aliases)
	}
	if aliases[0] != aliasSID {
		t.Fatalf("GetUserAliasSIDsBySID[0] = %q, want %q", aliases[0], aliasSID)
	}
}
