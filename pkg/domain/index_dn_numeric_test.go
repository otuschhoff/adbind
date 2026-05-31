package domain

import (
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestIndexDNUIDGIDFromMaybeIndexRecord(t *testing.T) {
	idx := newIndex("testdomain.local", nil)
	rec := ldapcache.ObjectRecord{
		DN: "CN=alice,DC=testdomain,DC=local",
		Attributes: map[string][]string{
			"objectclass":    {"top", "person", "user"},
			"samaccountname": {"alice"},
			"uidnumber":      {"1001"},
			"gidnumber":      {"1002"},
		},
	}

	idx.MaybeIndexRecord(rec)

	if got := idx.GetUIDByDN(rec.DN); got != 1001 {
		t.Fatalf("GetUIDByDN = %d, want %d", got, 1001)
	}
	if got := idx.GetGIDByDN(rec.DN); got != 1002 {
		t.Fatalf("GetGIDByDN = %d, want %d", got, 1002)
	}
}

func TestIndexDNUIDGIDSettersAndGetters(t *testing.T) {
	idx := newIndex("testdomain.local", nil)
	dn := "CN=devs,DC=testdomain,DC=local"

	idx.setDNUID(dn, 22001)
	idx.setDNGID(dn, 33001)

	if got := idx.GetUIDByDN(dn); got != 22001 {
		t.Fatalf("GetUIDByDN = %d, want %d", got, 22001)
	}
	if got := idx.GetGIDByDN(dn); got != 33001 {
		t.Fatalf("GetGIDByDN = %d, want %d", got, 33001)
	}
}

func TestIndexListUserSAMsFromMemorySorted(t *testing.T) {
	idx := newIndex("testdomain.local", nil)
	idx.set(idxUserSAMPrefix, "bob", "CN=bob,DC=testdomain,DC=local")
	idx.set(idxUserSAMPrefix, "alice", "CN=alice,DC=testdomain,DC=local")

	got := idx.ListUserSAMs()
	if len(got) != 2 {
		t.Fatalf("ListUserSAMs len = %d, want 2", len(got))
	}
	if got[0] != "alice" || got[1] != "bob" {
		t.Fatalf("ListUserSAMs = %#v, want [\"alice\", \"bob\"]", got)
	}
}

func TestIndexListUserSAMsFromStore(t *testing.T) {
	dir := t.TempDir()
	store, err := persist.Open(filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatalf("persist.Open() failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	seed := newIndex("testdomain.local", store)
	seed.set(idxUserSAMPrefix, "charlie", "CN=charlie,DC=testdomain,DC=local")
	seed.set(idxUserSAMPrefix, "alice", "CN=alice,DC=testdomain,DC=local")

	idx := newIndex("testdomain.local", store)
	got := idx.ListUserSAMs()
	if len(got) != 2 {
		t.Fatalf("ListUserSAMs len = %d, want 2", len(got))
	}
	if got[0] != "alice" || got[1] != "charlie" {
		t.Fatalf("ListUserSAMs = %#v, want [\"alice\", \"charlie\"]", got)
	}
}

func TestIndexMaybeIndexRecordMaintainsEligibleListUsers(t *testing.T) {
	idx := newIndex("testdomain.local", nil)
	rec := ldapcache.ObjectRecord{
		DN: "CN=alice,DC=testdomain,DC=local",
		Attributes: map[string][]string{
			"objectclass":    {"top", "person", "user"},
			"objectcategory": {"CN=Person,CN=Schema,CN=Configuration,DC=testdomain,DC=local"},
			"samaccountname": {"alice"},
			"uidnumber":      {"1001"},
			"gidnumber":      {"0"},
			"loginshell":     {"/bin/bash"},
		},
	}

	idx.MaybeIndexRecord(rec)
	eligible := idx.ListEligibleUserSAMs()
	if len(eligible) != 1 || eligible[0] != "alice" {
		t.Fatalf("ListEligibleUserSAMs = %#v, want [\"alice\"]", eligible)
	}

	rec.Attributes["loginshell"] = []string{""}
	idx.MaybeIndexRecord(rec)
	eligible = idx.ListEligibleUserSAMs()
	if len(eligible) != 0 {
		t.Fatalf("ListEligibleUserSAMs after invalid update = %#v, want empty", eligible)
	}
}
