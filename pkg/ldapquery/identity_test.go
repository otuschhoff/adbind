package ldapquery

import (
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

type identitySearcher func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (s identitySearcher) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) { return s(req) }

func TestNameLookupsVerifyReturnedAccountName(t *testing.T) {
	entry := ldap.NewEntry("CN=bob", map[string][]string{
		"sAMAccountName": {"bob"}, "uidNumber": {"1001"}, "gidNumber": {"1002"},
	})
	q := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}), "", 0)
	if user, err := q.GetUserByName("alice"); user != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("different account name accepted: %+v %v", user, err)
	}
	if group, err := q.GetGroupByName("alice"); group != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("different group name accepted: %+v %v", group, err)
	}
}

func TestFullLookupsRejectNoninvertibleSIDs(t *testing.T) {
	entry := ldap.NewEntry("CN=alice", map[string][]string{
		"sAMAccountName": {"alice"}, "uidNumber": {"65536"}, "gidNumber": {"65537"}, "objectSid": {"S-1-5-21-5-7-6-1001"},
	})
	other := ldap.NewEntry("CN=bob", map[string][]string{
		"sAMAccountName": {"bob"}, "uidNumber": {"65538"}, "gidNumber": {"65539"}, "objectSid": {"S-1-5-21-5-7-6-1001"},
	})
	q := NewQueryExecutor(nil, identitySearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if strings.Contains(req.Filter, "objectSid=") || strings.Contains(req.Filter, "uidNumber=*") || strings.Contains(req.Filter, "gidNumber=*") {
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry, other}}, nil
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}), "", 0)
	for _, lookup := range []func() error{
		func() error { _, err := q.GetUserByName("alice"); return err },
		func() error { _, err := q.GetUserByUID(65536); return err },
		func() error { _, err := q.GetGroupByName("alice"); return err },
		func() error { _, err := q.GetGroupByGID(65537); return err },
		func() error { _, err := q.ListUsers(); return err },
		func() error { _, err := q.ListGroups(); return err },
	} {
		if err := lookup(); !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
			t.Fatalf("noninvertible SID returned metadata: %v", err)
		}
	}
}

func TestIdentityLookupsRejectInvalidAndDuplicateResults(t *testing.T) {
	valid := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
		"sAMAccountName": {"alice"}, "uidNumber": {"65536"}, "gidNumber": {"65537"},
	})
	for _, result := range []*ldap.SearchResult{
		nil,
		{},
		{Entries: []*ldap.Entry{nil}},
		{Entries: []*ldap.Entry{valid, valid}},
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=missing", map[string][]string{"sAMAccountName": {"missing"}})}},
	} {
		q := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return result, nil }), "", 0)
		for _, lookup := range []func() error{
			func() error { _, err := q.GetUserByName("alice"); return err },
			func() error { _, err := q.GetUserByUID(65536); return err },
			func() error { _, err := q.GetGroupByName("alice"); return err },
			func() error { _, err := q.GetGroupByGID(65537); return err },
		} {
			if err := lookup(); err == nil {
				t.Fatal("invalid or ambiguous result succeeded")
			}
		}
	}
}

func TestIdentityListsRejectDuplicateIDsAcrossPages(t *testing.T) {
	entry := ldap.NewEntry("CN=alice", map[string][]string{"sAMAccountName": {"alice"}, "uidNumber": {"1001"}, "gidNumber": {"1002"}})
	for _, listUsers := range []bool{true, false} {
		calls := 0
		q := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			calls++
			page := ldap.NewControlPaging(1)
			if calls == 1 {
				page.SetCookie([]byte("next"))
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry}, Controls: []ldap.Control{page}}, nil
		}), "", 1)
		var err error
		if listUsers {
			_, err = q.ListUsers()
		} else {
			_, err = q.ListGroups()
		}
		if calls != 2 || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
			t.Fatalf("paged duplicate accepted: calls=%d err=%v", calls, err)
		}
	}
}

func TestBindTargetResolutionDoesNotRequirePOSIX(t *testing.T) {
	entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"sAMAccountName": {"alice"}})
	q := NewQueryExecutor(nil, identitySearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if len(req.Attributes) != 1 || req.Attributes[0] != "distinguishedName" {
			t.Fatal("bind lookup depends on POSIX attributes")
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}), "DC=example,DC=test", 0)
	if dn, err := q.UserDNByName("alice"); err != nil || dn != entry.DN {
		t.Fatalf("non-POSIX bind target rejected: %q %v", dn, err)
	}
}

func TestNumericLookupRequiresRequestedIDAndWrapsSearchErrors(t *testing.T) {
	entry := ldap.NewEntry("CN=alice", map[string][]string{"sAMAccountName": {"alice"}, "uidNumber": {"2"}, "gidNumber": {"3"}})
	q := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}), "", 0)
	if _, err := q.GetUserByUID(1); !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("mismatched UID accepted: %v", err)
	}
	if _, err := q.GetGroupByGID(1); !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("mismatched GID accepted: %v", err)
	}
	want := errors.New("search failed")
	q = NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return nil, want
	}), "", 0)
	if _, err := q.GetUserByName("alice"); !errors.Is(err, want) {
		t.Fatalf("search cause lost: %v", err)
	}
}

func TestPOSIXListsExcludeMissingPrimaryGIDButRejectItsUIDCollision(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		alice := ldap.NewEntry("CN=alice", map[string][]string{"sAMAccountName": {"alice"}, "uidNumber": {"65536"}, "gidNumber": {"65537"}})
		bobID := "65538"
		if duplicate {
			bobID = "65536"
		}
		bob := ldap.NewEntry("CN=bob", map[string][]string{"sAMAccountName": {"bob"}, "uidNumber": {bobID}})
		q := NewQueryExecutor(nil, identitySearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if req.Filter != "(&(objectClass=user)(uidNumber=*))" {
				t.Fatal("enumeration hides partially mapped UID owners")
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{alice, bob}}, nil
		}), "", 0)
		users, err := q.ListUsers()
		if duplicate {
			if !errors.Is(err, ldapattr.ErrAmbiguousMapping) || users != nil {
				t.Fatalf("partial identity concealed UID collision: %+v %v", users, err)
			}
		} else if err != nil || len(users) != 1 || users[0].UID != 65536 {
			t.Fatalf("non-POSIX user not excluded: %+v %v", users, err)
		}
	}
}

func TestBindTargetRejectsInvalidAndAmbiguousDNs(t *testing.T) {
	for _, entries := range [][]*ldap.Entry{
		{ldap.NewEntry("", nil)},
		{ldap.NewEntry("not a DN", nil)},
		{ldap.NewEntry("CN=alice", nil), ldap.NewEntry("CN=bob", nil)},
	} {
		q := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: entries}, nil
		}), "", 0)
		if dn, err := q.UserDNByName("alice"); dn != "" || err == nil {
			t.Fatalf("unchecked bind target accepted: %q %v", dn, err)
		}
	}
}
