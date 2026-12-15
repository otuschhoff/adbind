package domain

import (
	"errors"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

func TestDomainListsRejectPartialCorruptCache(t *testing.T) {
	for _, list := range []string{"users", "groups"} {
		t.Run(list, func(t *testing.T) {
			stores := new(persist.Owner)
			store, err := stores.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeFixtureStore(t, stores) })
			domain, err := New(nil, Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			entry := ldap.NewEntry("CN=aaa,"+domain.baseDN, map[string][]string{
				"objectClass": {"user"}, "sAMAccountName": {"aaa"}, "uidNumber": {"1001"}, "gidNumber": {"1002"},
			})
			if list == "groups" {
				entry = ldap.NewEntry("CN=aaa,"+domain.baseDN, map[string][]string{
					"objectClass": {"group"}, "sAMAccountName": {"aaa"}, "gidNumber": {"1002"},
				})
			}
			if err := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", entry, nil); err != nil {
				t.Fatal(err)
			}
			if err := store.SetCBOR("ldap:obj:v2:example.test:cn=zzz,"+domain.baseDN, "corrupt shape"); err != nil {
				t.Fatal(err)
			}
			if list == "users" {
				if result, err := domain.ListUsers(); result != nil || !errors.Is(err, persist.ErrCorrupt) {
					t.Fatalf("partial user inventory appeared complete: %+v %v", result, err)
				}
			} else {
				if result, err := domain.ListGroups(); result != nil || !errors.Is(err, persist.ErrCorrupt) {
					t.Fatalf("partial group inventory appeared complete: %+v %v", result, err)
				}
			}
		})
	}
}

func TestFailedIndexTimestampNeverBecomesFresh(t *testing.T) {
	store, err := persist.Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	index := newIndex(nil, "example.test", store)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := index.SetListUsersRefreshedAt(time.Now()); err == nil {
		t.Fatal("failed timestamp write appeared successful")
	}
	if !index.GetListUsersRefreshedAt().IsZero() {
		t.Fatal("failed timestamp write established freshness")
	}
}

func TestIndexScanRemainsBoundToClosedOwnerStore(t *testing.T) {
	store, err := persist.Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	index := newIndex(nil, "example.test", store)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for name, action := range map[string]func() error{
		"users":           func() error { _, err := index.ListUserSAMs(); return err },
		"eligible-users":  func() error { _, err := index.ListEligibleUserSAMs(); return err },
		"eligible-groups": func() error { _, err := index.ListEligibleGroupSAMs(); return err },
		"group-summaries": func() error { _, err := index.ListGroupSummaries(); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := action(); err == nil {
				t.Fatal("configured closed store became an empty complete scan")
			}
		})
	}
}

func TestFutureIndexTimestampIsNotACompletedRefresh(t *testing.T) {
	store, err := persist.Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close index fixture store: %v", closeErr)
		}
	}()
	index := newIndex(nil, "example.test", store)
	if err := store.SetCBOR(index.metaKey(idxListUsersMetaKey), indexTimestampValue{Unix: time.Now().Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if !index.GetListUsersRefreshedAt().IsZero() {
		t.Fatal("future metadata suppressed a required refresh")
	}
}

func TestGroupInventoryDoesNotDependOnOptionalDiskHints(t *testing.T) {
	stores := new(persist.Owner)
	store, err := stores.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFixtureStore(t, stores) })
	domain, err := New(nil, Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	entry := ldap.NewEntry("CN=group,"+domain.baseDN, map[string][]string{
		"objectClass": {"group"}, "sAMAccountName": {"group"}, "gidNumber": {"1002"},
	})
	if saveErr := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", entry, nil); saveErr != nil {
		t.Fatal(saveErr)
	}
	if deleteErr := store.DeletePrefix("ldap:idx:v2:"); deleteErr != nil {
		t.Fatal(deleteErr)
	}
	groups, err := domain.ListGroups()
	if err != nil || len(groups) != 1 || groups[0].Name != "group" || groups[0].GID != 1002 {
		t.Fatalf("hint loss truncated authoritative inventory: %+v %v", groups, err)
	}
}
