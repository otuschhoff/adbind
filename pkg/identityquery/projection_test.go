package identityquery

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestCanonicalRecordsRetainSelectedOwnerWithoutRewritingProviderNames(t *testing.T) {
	first, second := fixtureBackend(), fixtureBackend()
	second.users[0] = &ldapattr.UserInfo{Username: "alice", UID: 1002, GID: 3001, SID: "S-1-5-21-3-6-5-1002"}
	second.groups = []*ldapattr.GroupInfo{{Name: "primary", GID: 3001, SID: "S-1-5-21-3-6-5-3001"}}
	s := serviceFor(t, first, second)
	for _, call := range []func() (*ldapattr.UserInfo, error){
		func() (*ldapattr.UserInfo, error) { return s.UserByUID(t.Context(), 1002) },
		func() (*ldapattr.UserInfo, error) { return s.UserByName(t.Context(), "B\\alice") },
		func() (*ldapattr.UserInfo, error) { return s.UserBySID(t.Context(), second.users[0].SID) },
	} {
		if user, err := call(); err != nil || user.Domain != "b.test" || user.Username != "alice" || user.DN != "" {
			t.Fatalf("canonical numeric identity lost namespace: %+v %v", user, err)
		}
	}
	if group, err := s.GroupByGID(t.Context(), 3001); err != nil || group.Domain != "b.test" || group.Name != "primary" {
		t.Fatalf("canonical group owner: %+v %v", group, err)
	}
	if second.users[0].Domain != "" || second.groups[0].Domain != "" {
		t.Fatal("query ownership mutated provider records")
	}
}

func TestInventoryRejectsDuplicateAndMalformedNames(t *testing.T) {
	b := fixtureBackend()
	b.users = append(b.users, &ldapattr.UserInfo{Username: "ALICE", UID: 1002, GID: 2001})
	b.groups = append(b.groups, &ldapattr.GroupInfo{Name: "EXTRA", GID: 3001})
	s := serviceFor(t, b)
	if value, err := s.UserNames(t.Context()); value != nil || CodeOf(err) != Ambiguous {
		t.Fatalf("duplicate name inventory: %v %v", value, err)
	}
	if value, err := s.GroupNames(t.Context()); value != nil || CodeOf(err) != Ambiguous {
		t.Fatalf("duplicate group inventory: %v %v", value, err)
	}
	b.users = b.users[:1]
	b.groups = b.groups[:2]
	b.users[0].Username = " "
	b.groups[1].Name = "bad\nname"
	if value, err := s.UserNames(t.Context()); value != nil || CodeOf(err) != InvalidMapping {
		t.Fatalf("malformed user inventory: %v %v", value, err)
	}
	if value, err := s.GroupNames(t.Context()); value != nil || CodeOf(err) != InvalidMapping {
		t.Fatalf("malformed group inventory: %v %v", value, err)
	}
}
