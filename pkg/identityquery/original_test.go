package identityquery

import (
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestOriginalIdentityValidatedAllowlistAndOwnership(t *testing.T) {
	for _, kind := range []Kind{0, User, Group} {
		backend := fixtureBackend()
		backend.groups[1].Members = []string{"CN=private,DC=foreign,DC=test"}
		service := serviceFor(t, backend)
		name, dn, sid := "alice", backend.users[0].DN, backend.users[0].SID
		if kind == Group {
			name, dn, sid = "extra", backend.groups[1].DN, backend.groups[1].SID
		}
		result, err := service.OriginalIdentity(t.Context(), name, kind)
		if err != nil || result.DN != dn || result.Account.SID != sid || result.Account.Domain != "a.test" {
			t.Fatalf("typed original identity: %+v %v", result, err)
		}
	}
	for _, dn := range []string{
		"", "bad-dn", "CN=alice,DC=other,DC=test", "CN=alice\x00,DC=a,DC=test",
		"CN=alice,DC=child,DC=a,DC=test", "CN=alice\xff,DC=a,DC=test",
	} {
		backend := fixtureBackend()
		backend.users[0].DN = dn
		if result, err := serviceFor(t, backend).OriginalIdentity(t.Context(), "alice", User); CodeOf(err) != InvalidMapping || result != (OriginalIdentity{}) {
			t.Fatalf("invalid original DN exposed: %+v %v", result, err)
		}
	}
	backend := fixtureBackend()
	backend.users[0].SID = "S-1-5-21-5-7-6-9999"
	backend.onRead = func() {
		if backend.calls.Load() > 3 {
			backend.revision.Add(1)
		}
	}
	if result, err := serviceFor(t, backend).OriginalIdentity(t.Context(), "alice", User); CodeOf(err) != Busy || result != (OriginalIdentity{}) {
		t.Fatalf("changing public attribute projection escaped its fence: %+v %v", result, err)
	}
	if _, err := serviceFor(t, fixtureBackend()).OriginalIdentity(t.Context(), "alice", Kind(99)); CodeOf(err) != InvalidRequest {
		t.Fatal("unknown original identity class accepted", err)
	}
}

func TestTypedNamesResolveClassBeforeCrossDomainAmbiguity(t *testing.T) {
	first, second := fixtureBackend(), fixtureBackend()
	second.users = nil
	second.groups = []*ldapattr.GroupInfo{{Name: "alice", GID: 2999, SID: "S-1-5-21-3-6-5-2999", DN: "CN=alice,DC=b,DC=test"}}
	service := serviceFor(t, first, second)
	if _, err := service.LookupName(t.Context(), "alice"); CodeOf(err) != Ambiguous {
		t.Fatal("untyped name collision picked a winner", err)
	}
	for _, kind := range []Kind{User, Group} {
		result, err := service.LookupNameKind(t.Context(), "alice", kind)
		if err != nil || result.Kind != kind || !strings.EqualFold(result.Name, "alice") {
			t.Fatalf("typed cross-domain name: %+v %v", result, err)
		}
	}
	if _, err := service.LookupNameKind(t.Context(), "A\\extra", User); CodeOf(err) != NotFound {
		t.Fatal("typed name returned wrong object class", err)
	}
	if _, err := service.LookupNameKind(t.Context(), "alice", 0); CodeOf(err) != InvalidRequest {
		t.Fatal("untyped class accepted by typed API", err)
	}
}
