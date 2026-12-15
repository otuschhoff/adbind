package domain

import (
	"errors"
	"fmt"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

func identityDomain(t *testing.T, entries ...*ldap.Entry) *Domain {
	t.Helper()
	stores := persist.NewOwner(nil)
	if _, err := stores.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFixtureStore(t, stores) })
	for _, entry := range entries {
		if err := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
			t.Fatal(err)
		}
	}
	d, err := New(nil, Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func posixEntry(name, class, uid, gid, sid string) *ldap.Entry {
	return ldap.NewEntry("CN="+name+",DC=example,DC=test", map[string][]string{
		"objectClass": {class}, "sAMAccountName": {name}, "uidNumber": {uid}, "gidNumber": {gid}, "objectSid": {sid},
	})
}

func TestCachedNameLookupRejectsNormalizedNameAmbiguity(t *testing.T) {
	d := identityDomain(t,
		posixEntry("Alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"),
		posixEntry(" alice ", "user", "1002", "2001", "S-1-5-21-5-7-6-1002"),
	)
	if user, err := d.GetUser("alice"); user != nil || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
		t.Fatalf("normalized account-name collision hidden: %+v %v", user, err)
	}
}

func TestDNMappingsRequireCorrectClassAndPreserveSharedPrimaryGroup(t *testing.T) {
	alice := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	group := posixEntry("devs", "group", "1001", "2001", "S-1-5-21-5-7-6-2001")
	device := posixEntry("device", "device", "1001", "2001", "S-1-5-21-5-7-6-3001")
	d := identityDomain(t, alice, group, device)
	for _, dn := range []string{group.DN, device.DN, "", "malformed,DC=example,DC=test", "CN=alice,DC=other,DC=test"} {
		if id, err := d.GetUIDByDN(dn); id != 0 || !errors.Is(err, ldapattr.ErrInvalidMapping) {
			t.Fatalf("invalid class/DN acquired another user's UID: %d %v", id, err)
		}
	}
	for _, dn := range []string{alice.DN, group.DN} {
		if id, err := d.GetGIDByDN(dn); id != 2001 || err != nil {
			t.Fatalf("valid/shared primary GID rejected: %d %v", id, err)
		}
	}
	if id, err := d.GetGIDByDN(device.DN); id != 0 || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("nonidentity object mapped as group: %d %v", id, err)
	}
}

func TestCachedIdentityStrictPolicy(t *testing.T) {
	for _, raw := range []string{"", "0", "bogus", "1001tail", " 1001", "4294967295", "4294967296"} {
		t.Run(fmt.Sprintf("%q", raw), func(t *testing.T) {
			entry := posixEntry("alice", "user", raw, "1002", "S-1-5-21-5-7-6-1001")
			d := identityDomain(t, entry)
			if user, err := d.GetUser("alice"); err == nil || user != nil {
				t.Fatalf("invalid cached user returned: %+v %v", user, err)
			}
			if id, err := d.SIDToUID("S-1-5-21-5-7-6-1001"); err == nil || id != 0 {
				t.Fatalf("invalid cached SID mapped: %d %v", id, err)
			}
			if id, err := d.GetUIDByDN(entry.DN); err == nil || id != 0 {
				t.Fatalf("invalid DN mapping: %d %v", id, err)
			}
			if user, _, err := d.GetUserTimed("alice"); err == nil || user != nil {
				t.Fatalf("timed path bypassed policy: %+v %v", user, err)
			}
		})
	}
}

func TestCachedDuplicateMappingsFailAcrossAllPaths(t *testing.T) {
	aliceSID, bobSID := "S-1-5-21-5-7-6-1001", "S-1-5-21-3-6-5-1001"
	groupSID := "S-1-5-21-5-7-6-2001"
	d := identityDomain(t,
		posixEntry("alice", "user", "1001", "2001", aliceSID),
		posixEntry("bob", "user", "1001", "2001", bobSID),
		posixEntry("devs", "group", "", "2001", groupSID),
		posixEntry("ops", "group", "", "2001", "S-1-5-21-3-6-5-2001"),
	)
	checks := []func() error{
		func() error { _, err := d.GetUser("alice"); return err },
		func() error { _, _, err := d.GetUserTimed("alice"); return err },
		func() error { _, err := d.GetUserByUID(1001); return err },
		func() error { _, _, err := d.GetUserByUIDTimed(1001); return err },
		func() error { _, err := d.GetUserBySID(aliceSID); return err },
		func() error { _, err := d.SIDToUID(aliceSID); return err },
		func() error { _, err := d.UIDToSID(1001); return err },
		func() error { _, err := d.GetUIDByDN("CN=alice,DC=example,DC=test"); return err },
		func() error { _, err := d.GetGroup("devs"); return err },
		func() error { _, _, err := d.GetGroupTimed("devs"); return err },
		func() error { _, err := d.GetGroupByGID(2001); return err },
		func() error { _, _, err := d.GetGroupByGIDTimed(2001); return err },
		func() error { _, err := d.SIDToGID(groupSID); return err },
		func() error { _, err := d.GIDToSID(2001); return err },
		func() error { _, err := d.GetGIDByDN("CN=devs,DC=example,DC=test"); return err },
	}
	for index, check := range checks {
		if err := check(); !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
			t.Fatalf("path %d accepted duplicate mapping: %v", index, err)
		}
	}
}

func TestCachedLargeIDsRoundTripAndSharedPrimaryGroup(t *testing.T) {
	aSID, bSID := "S-1-5-21-5-7-6-1001", "S-1-5-21-3-6-5-1001"
	d := identityDomain(t,
		posixEntry("alice", "user", "65536", "65538", aSID),
		posixEntry("bob", "user", "4294967294", "65538", bSID),
		posixEntry("devs", "group", "", "65538", "S-1-5-21-5-7-6-2001"),
	)
	for sid, want := range map[string]uint32{aSID: 65536, bSID: ldapattr.MaxPOSIXID} {
		id, err := d.SIDToUID(sid)
		if err != nil || id != want {
			t.Fatalf("forward: %d %v, want %d", id, err, want)
		}
		if actual, err := d.UIDToSID(id); err != nil || actual != sid {
			t.Fatalf("reverse: %q %v", actual, err)
		}
		if user, err := d.GetUserByUID(id); err != nil || user.GID != 65538 {
			t.Fatalf("shared primary group rejected: %+v %v", user, err)
		}
	}
}

func TestCacheNormalizationCannotConcealAmbiguousAttributes(t *testing.T) {
	entry := posixEntry("alice", "user", "1001", "1002", "S-1-5-21-5-7-6-1001")
	entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "UIDNUMBER", Values: []string{"1003"}})
	d := identityDomain(t, entry)
	if _, err := d.GetUser("alice"); !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
		t.Fatalf("cache normalization hid duplicate attribute: %v", err)
	}
}

func TestCachedPOSIXEnumerationIsDistinctFromNameInventory(t *testing.T) {
	d := identityDomain(t,
		posixEntry("alice", "user", "4294967294", "65536", "S-1-5-21-5-7-6-1001"),
		posixEntry("nomapping", "user", "", "", "S-1-5-21-5-7-6-1002"),
		posixEntry("nogroup", "user", "65537", "", "S-1-5-21-5-7-6-1003"),
		posixEntry("devs", "group", "", "65536", "S-1-5-21-5-7-6-2001"),
		posixEntry("nogid", "group", "", "", "S-1-5-21-5-7-6-2002"),
	)
	names, err := d.ListUsers()
	if err != nil || len(names) != 3 {
		t.Fatalf("name-only inventory changed: %+v %v", names, err)
	}
	users, err := d.ListPOSIXUsers()
	if err != nil || len(users) != 1 || users[0].UID != ldapattr.MaxPOSIXID || users[0].GID != 65536 {
		t.Fatalf("POSIX users fabricated, omitted or truncated: %+v %v", users, err)
	}
	groups, err := d.ListPOSIXGroups()
	if err != nil || len(groups) != 1 || groups[0].GID != 65536 {
		t.Fatalf("POSIX groups fabricated or omitted: %+v %v", groups, err)
	}
}

func TestCachedEnumerationRejectsPartialAndAmbiguousMappings(t *testing.T) {
	for _, variant := range []string{"invalid", "duplicate-id", "partial-duplicate-id", "duplicate-sid"} {
		t.Run(variant, func(t *testing.T) {
			alice := posixEntry("alice", "user", "1001", "1002", "S-1-5-21-5-7-6-1001")
			bob := posixEntry("bob", "user", "1003", "1002", "S-1-5-21-5-7-6-1003")
			setValues := func(name string, values ...string) {
				for _, attr := range bob.Attributes {
					if attr.Name == name {
						attr.Values, attr.ByteValues = values, nil
					}
				}
			}
			switch variant {
			case "invalid":
				setValues("uidNumber", "1003tail")
			case "duplicate-id", "partial-duplicate-id":
				setValues("uidNumber", "1001")
				if variant == "partial-duplicate-id" {
					setValues("gidNumber")
				}
			case "duplicate-sid":
				setValues("objectSid", "S-1-5-21-5-7-6-1001")
			}
			d := identityDomain(t, alice, bob)
			users, err := d.ListPOSIXUsers()
			want := ldapattr.ErrAmbiguousMapping
			if variant == "invalid" {
				want = ldapattr.ErrInvalidMapping
			}
			if !errors.Is(err, want) || users != nil {
				t.Fatalf("got users=%v, err=%v; want no partial inventory and cause %v", users, err, want)
			}
		})
	}
}

func TestCachedReverseMappingRejectsDuplicateSID(t *testing.T) {
	sid := "S-1-5-21-5-7-6-1001"
	d := identityDomain(t, posixEntry("alice", "user", "1001", "1002", sid), posixEntry("bob", "user", "1003", "1002", sid))
	if actual, err := d.UIDToSID(1001); actual != "" || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
		t.Fatalf("noninvertible reverse mapping accepted: %q %v", actual, err)
	}
}

func TestCachedMembershipStrictPolicy(t *testing.T) {
	for _, raw := range []string{"", "invalid", "0", "4294967295", "65536"} {
		t.Run(fmt.Sprintf("%q", raw), func(t *testing.T) {
			group := posixEntry("devs", "group", "", raw, "S-1-5-21-5-7-6-2001")
			group.Attributes = append(group.Attributes, &ldap.EntryAttribute{Name: "groupType", Values: []string{"2147483650"}})
			user := posixEntry("alice", "user", "1001", "1002", "S-1-5-21-5-7-6-1001")
			user.Attributes = append(user.Attributes, &ldap.EntryAttribute{Name: "memberOf", Values: []string{group.DN, group.DN}})
			d := identityDomain(t, user, group)
			gids, err := d.GetUserGroups("alice")
			switch raw {
			case "":
				if err != nil || len(gids) != 0 {
					t.Fatalf("non-POSIX membership not excluded: %v %v", gids, err)
				}
			case "65536":
				if err != nil || len(gids) != 1 || gids[0] != 65536 {
					t.Fatalf("valid membership not deduplicated: %v %v", gids, err)
				}
			default:
				if err == nil || gids != nil {
					t.Fatalf("malformed membership returned partial success: %v %v", gids, err)
				}
			}
		})
	}
}
