package sidlookup

import (
	"fmt"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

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

	lookup := NewLookup(searcher, baseDN, "")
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

	lookup := NewLookup(searcher, baseDN, "")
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

	lookup := NewLookup(searcher, baseDN, "")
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
