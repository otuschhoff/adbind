package domain

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	goLDAP "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func closeFixtureGlobalStore(t *testing.T) {
	t.Helper()
	if err := persist.CloseGlobal(); err != nil {
		t.Errorf("close fixture store: %v", err)
	}
}

func resetFixtureGlobalStore(t *testing.T) {
	t.Helper()
	if err := persist.CloseGlobal(); err != nil {
		t.Fatalf("reset fixture store: %v", err)
	}
}

func TestScopedCacheRejectsForeignIdentitiesAndBoundsHints(t *testing.T) {
	resetFixtureGlobalStore(t)
	if _, err := persist.InitializeGlobal(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFixtureGlobalStore(t) })
	for _, entry := range []*goLDAP.Entry{
		goLDAP.NewEntry("CN=alice,DC=foreign,DC=test", map[string][]string{"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uidNumber": {"1001"}, "gidNumber": {"2001"}}),
		goLDAP.NewEntry("CN=devs,DC=foreign,DC=test", map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"devs"}, "gidNumber": {"2001"}, "memberUid": {"alice"}}),
	} {
		if err := (ldapcache.Writer{}).SaveProjectedEntry("dc.foreign.test", entry, []string{"*"}); err != nil {
			t.Fatal(err)
		}
	}
	domain, err := New(Config{DNSDomain: "local.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	if user, err := domain.GetUserByUID(1001); err == nil || user != nil {
		t.Fatal("foreign user accepted")
	}
	if group, err := domain.GetGroupByGID(2001); err == nil || group != nil {
		t.Fatal("foreign group accepted")
	}
	if user, _, err := domain.GetUserByUIDTimed(1001); err == nil || user != nil {
		t.Fatal("foreign timed user accepted")
	}
	if group, _, err := domain.GetGroupByGIDTimed(2001); err == nil || group != nil {
		t.Fatal("foreign timed group accepted")
	}
	index := newIndex("local.test", nil)
	for number := 0; number < 20000; number++ {
		index.setUserSID(fmt.Sprintf("S-1-5-21-%d", number), fmt.Sprintf("CN=user%d,DC=local,DC=test", number))
	}
	if len(index.userSID) > 16000 || index.hintBytes > 16<<20 {
		t.Fatal("hint capacity exceeded")
	}
	index.setGroupSummaryByGID(100, "oversized", []string{strings.Repeat("x", 1<<20)}, "CN=oversized,DC=local,DC=test")
	if _, found := index.groupGIDHot[100]; found {
		t.Fatal("oversized membership hint accepted")
	}
}

func TestLookupSIDCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	userEntry := &goLDAP.Entry{DN: "CN=alice,DC=testdomain,DC=local"}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"alice"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-1001"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", userEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	name, accountType, err := d.LookupSID("S-1-5-21-5-7-6-1001")
	if err != nil {
		t.Fatalf("LookupSID returned error: %v", err)
	}
	if name != "alice" {
		t.Fatalf("LookupSID name = %q, want %q", name, "alice")
	}
	if accountType != 1 {
		t.Fatalf("LookupSID accountType = %d, want %d", accountType, 1)
	}
}

func TestLookupNameCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	groupEntry := &goLDAP.Entry{DN: "CN=devs,DC=testdomain,DC=local"}
	groupEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"devs"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-2001"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", groupEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	sid, accountType, err := d.LookupName("devs")
	if err != nil {
		t.Fatalf("LookupName returned error: %v", err)
	}
	if sid != "S-1-5-21-5-7-6-2001" {
		t.Fatalf("LookupName sid = %q, want %q", sid, "S-1-5-21-5-7-6-2001")
	}
	if accountType != 2 {
		t.Fatalf("LookupName accountType = %d, want %d", accountType, 2)
	}
}

func TestGetUserByUIDCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	userEntry := &goLDAP.Entry{DN: "CN=alice,DC=testdomain,DC=local"}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"alice"}},
		{Name: "uidNumber", Values: []string{"1001"}},
		{Name: "gidNumber", Values: []string{"1002"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", userEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	user, err := d.GetUserByUID(1001)
	if err != nil {
		t.Fatalf("GetUserByUID returned error: %v", err)
	}
	if user == nil || user.Username != "alice" {
		t.Fatalf("GetUserByUID user = %#v, want username alice", user)
	}
}

func TestGetGroupByGIDCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	groupEntry := &goLDAP.Entry{DN: "CN=devs,DC=testdomain,DC=local"}
	groupEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"devs"}},
		{Name: "gidNumber", Values: []string{"3001"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", groupEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	group, err := d.GetGroupByGID(3001)
	if err != nil {
		t.Fatalf("GetGroupByGID returned error: %v", err)
	}
	if group == nil || group.Name != "devs" {
		t.Fatalf("GetGroupByGID group = %#v, want name devs", group)
	}
}

func TestGetUserByUIDCacheFirstNormalizesUsernameLowercase(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	userEntry := &goLDAP.Entry{DN: "CN=User01,DC=testdomain,DC=local"}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"USER01"}},
		{Name: "uidNumber", Values: []string{"10001"}},
		{Name: "gidNumber", Values: []string{"5000"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", userEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	user, err := d.GetUserByUID(10001)
	if err != nil {
		t.Fatalf("GetUserByUID returned error: %v", err)
	}
	if user == nil || user.Username != "user01" {
		t.Fatalf("GetUserByUID user = %#v, want username user01", user)
	}
}

func TestGetGroupByGIDCacheFirstNormalizesGroupNameLowercase(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	groupEntry := &goLDAP.Entry{DN: "CN=RES_UNIX_IT,DC=testdomain,DC=local"}
	groupEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"RES_UNIX_IT"}},
		{Name: "gidNumber", Values: []string{"5000"}},
		{Name: "groupType", Values: []string{"-2147483646"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", groupEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	group, err := d.GetGroupByGID(5000)
	if err != nil {
		t.Fatalf("GetGroupByGID returned error: %v", err)
	}
	if group == nil || group.Name != "res_unix_it" {
		t.Fatalf("GetGroupByGID group = %#v, want name res_unix_it", group)
	}
}

func TestGetGroupByGIDHotIndexNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.idx.setGroupSummaryByGID(3001, "devs", []string{"a", "b", "c", "d", "e", "f"}, "CN=devs,DC=testdomain,DC=local")
	(ldapcache.Writer{}).SaveEntry("dc1", goLDAP.NewEntry("CN=devs,DC=testdomain,DC=local", map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"devs"}, "gidNumber": {"3001"}, "memberUid": {"a", "b", "c", "d", "e", "f"}}))

	group, err := d.GetGroupByGID(3001)
	if err != nil {
		t.Fatalf("GetGroupByGID returned error: %v", err)
	}
	if group == nil || group.Name != "devs" {
		t.Fatalf("GetGroupByGID group = %#v, want name devs", group)
	}
	if len(group.Members) != 6 {
		t.Fatalf("GetGroupByGID members len = %d, want %d", len(group.Members), 6)
	}
}

func TestGetGroupByGIDTimedHotIndexNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.idx.setGroupSummaryByGID(3001, "devs", []string{"a", "b", "c", "d", "e", "f"}, "CN=devs,DC=testdomain,DC=local")
	(ldapcache.Writer{}).SaveEntry("dc1", goLDAP.NewEntry("CN=devs,DC=testdomain,DC=local", map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"devs"}, "gidNumber": {"3001"}, "memberUid": {"a", "b", "c", "d", "e", "f"}}))

	group, dur, err := d.GetGroupByGIDTimed(3001)
	if err != nil {
		t.Fatalf("GetGroupByGIDTimed returned error: %v", err)
	}
	if group == nil || group.Name != "devs" {
		t.Fatalf("GetGroupByGIDTimed group = %#v, want name devs", group)
	}
	if len(group.Members) != 6 {
		t.Fatalf("GetGroupByGIDTimed members len = %d, want %d", len(group.Members), 6)
	}
	if dur.LDAP != 0 {
		t.Fatalf("GetGroupByGIDTimed LDAP duration = %v, want 0", dur.LDAP)
	}
}

func TestListGroupsFromPersistedSummaryIndexNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	seed, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	seed.idx.setGroupSAMGID("devs", 3001)
	seed.idx.setGroupSummaryByGID(3001, "devs", []string{"alice", "bob"}, "CN=devs,DC=testdomain,DC=local")
	(ldapcache.Writer{}).SaveEntry("dc1", goLDAP.NewEntry("CN=devs,DC=testdomain,DC=local", map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"devs"}, "gidNumber": {"3001"}, "memberUid": {"alice", "bob"}}))

	// Recreate the domain so enumeration comes from persisted summary indexes, not in-memory state.
	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	groups, err := d.ListGroups()
	if err != nil {
		t.Fatalf("ListGroups returned error: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("ListGroups len = %d, want 1", len(groups))
	}
	if groups[0] == nil || groups[0].Name != "devs" {
		t.Fatalf("ListGroups[0] = %#v, want group devs", groups[0])
	}
	if groups[0].GID != 3001 {
		t.Fatalf("ListGroups[0].GID = %d, want 3001", groups[0].GID)
	}
	if len(groups[0].Members) != 2 {
		t.Fatalf("ListGroups[0].Members len = %d, want 2", len(groups[0].Members))
	}
	if groups[0].Members[0] != "alice" || groups[0].Members[1] != "bob" {
		t.Fatalf("ListGroups[0].Members = %#v, want [alice bob]", groups[0].Members)
	}
}

func TestGetUserBySIDCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	userEntry := &goLDAP.Entry{DN: "CN=alice,DC=testdomain,DC=local"}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"alice"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-1001"}},
		{Name: "uidNumber", Values: []string{"1001"}},
		{Name: "gidNumber", Values: []string{"1002"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", userEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	user, err := d.GetUserBySID("S-1-5-21-5-7-6-1001")
	if err != nil {
		t.Fatalf("GetUserBySID returned error: %v", err)
	}
	if user == nil || user.Username != "alice" {
		t.Fatalf("GetUserBySID user = %#v, want username alice", user)
	}
}

func TestListUsersReturnsOnlyEligibleADUsers(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.UpsertObjectRecord("CN=alice,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "person", "user"},
		"objectCategory": {"CN=Person,CN=Schema,CN=Configuration,DC=testdomain,DC=local"},
		"sAMAccountName": {"alice"},
		"uidNumber":      {"1001"},
		"gidNumber":      {"0"},
		"loginShell":     {"/bin/bash"},
	})
	d.UpsertObjectRecord("CN=bob,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "person", "user"},
		"objectCategory": {"CN=Person,CN=Schema,CN=Configuration,DC=testdomain,DC=local"},
		"sAMAccountName": {"bob"},
		"uidNumber":      {"0"},
		"gidNumber":      {"100"},
		"loginShell":     {"/bin/bash"},
	})
	d.UpsertObjectRecord("CN=carol,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "person", "user"},
		"objectCategory": {"CN=Person,CN=Schema,CN=Configuration,DC=testdomain,DC=local"},
		"sAMAccountName": {"carol"},
		"uidNumber":      {"1003"},
		"gidNumber":      {"100"},
		"loginShell":     {""},
	})

	users, err := d.ListUsers()
	if err != nil {
		t.Fatalf("ListUsers returned error: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("ListUsers len = %d, want 3", len(users))
	}
	if users[0] == nil || users[0].Username != "alice" {
		t.Fatalf("ListUsers[0] = %#v, want username alice", users[0])
	}
	if users[1] == nil || users[1].Username != "bob" {
		t.Fatalf("ListUsers[1] = %#v, want username bob", users[1])
	}
	if users[2] == nil || users[2].Username != "carol" {
		t.Fatalf("ListUsers[2] = %#v, want username carol", users[2])
	}
}

func TestListGroupsReturnsOnlyEligibleADGroups(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.UpsertObjectRecord("CN=devs,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"devs"},
		"gidNumber":      {"100"},
		"groupType":      {"-2147483646"},
	})
	d.UpsertObjectRecord("CN=nogid,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"nogid"},
		"groupType":      {"-2147483646"},
	})

	groups, err := d.ListGroups()
	if err != nil {
		t.Fatalf("ListGroups returned error: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("ListGroups len = %d, want 1", len(groups))
	}
	if groups[0] == nil || groups[0].Name != "devs" {
		t.Fatalf("ListGroups[0] = %#v, want name devs", groups[0])
	}
}

func TestGetUserGroupsCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	userEntry := &goLDAP.Entry{DN: "CN=alice,OU=Users,DC=testdomain,DC=local"}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"alice"}},
		{Name: "memberOf", Values: []string{"CN=devs,OU=Groups,DC=testdomain,DC=local", "CN=ops,OU=Groups,DC=testdomain,DC=local"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", userEntry)

	devsEntry := &goLDAP.Entry{DN: "CN=devs,OU=Groups,DC=testdomain,DC=local"}
	devsEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"devs"}},
		{Name: "gidNumber", Values: []string{"3001"}},
		{Name: "groupType", Values: []string{"-2147483646"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", devsEntry)

	opsEntry := &goLDAP.Entry{DN: "CN=ops,OU=Groups,DC=testdomain,DC=local"}
	opsEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"ops"}},
		{Name: "gidNumber", Values: []string{"3002"}},
		{Name: "groupType", Values: []string{"-2147483646"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", opsEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	gids, err := d.GetUserGroups("alice")
	if err != nil {
		t.Fatalf("GetUserGroups returned error: %v", err)
	}
	if len(gids) != 2 {
		t.Fatalf("GetUserGroups gids len = %d, want %d (%v)", len(gids), 2, gids)
	}
	if gids[0] != 3001 || gids[1] != 3002 {
		t.Fatalf("GetUserGroups gids = %v, want [3001 3002]", gids)
	}
}

func TestGetUserGroupsRejectsUnverifiedIndexNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.idx.setUserGroupsBySAM("alice", []uint32{3001, 3002})

	gids, err := d.GetUserGroups("alice")
	if err == nil || len(gids) != 0 {
		t.Fatalf("unverified group membership accepted: %v %v", gids, err)
	}
}

func TestGetUserGroupsTimedRejectsUnverifiedIndexNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.idx.setUserGroupsBySAM("alice", []uint32{3001, 3002})

	gids, _, err := d.GetUserGroupsTimed("alice")
	if err == nil || len(gids) != 0 {
		t.Fatalf("unverified timed membership accepted: %v %v", gids, err)
	}
}

func TestRecordSIDString_RejectsNonCanonicalSID(t *testing.T) {
	rec := ldapcache.ObjectRecord{
		Attributes: map[string][]string{
			"objectsid": {"\x01\x05\x00\x00\x00\x00\x00\x05"},
		},
	}

	if got := recordSIDString(rec); got != "" {
		t.Fatalf("recordSIDString() = %q, want empty for non-canonical SID", got)
	}
}

func TestRecordSIDString_AcceptsCanonicalSID(t *testing.T) {
	want := "S-1-5-21-5-7-6-7507"
	rec := ldapcache.ObjectRecord{
		Attributes: map[string][]string{
			"objectsid": {want},
		},
	}

	if got := recordSIDString(rec); got != want {
		t.Fatalf("recordSIDString() = %q, want %q", got, want)
	}
}

func TestGetUserGroupsCacheSkipsNonPosixAndDeduplicates(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	userEntry := &goLDAP.Entry{DN: "CN=alice,OU=Users,DC=testdomain,DC=local"}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"alice"}},
		{Name: "memberOf", Values: []string{
			"CN=devs,OU=Groups,DC=testdomain,DC=local",
			"CN=dist-list,OU=Groups,DC=testdomain,DC=local",
			"CN=legacy-a,OU=Groups,DC=testdomain,DC=local",
			"CN=legacy-b,OU=Groups,DC=testdomain,DC=local",
			"CN=devs,OU=Groups,DC=testdomain,DC=local",
		}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", userEntry)

	devsEntry := &goLDAP.Entry{DN: "CN=devs,OU=Groups,DC=testdomain,DC=local"}
	devsEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"devs"}},
		{Name: "gidNumber", Values: []string{"3001"}},
		{Name: "groupType", Values: []string{"-2147483646"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", devsEntry)

	distList := &goLDAP.Entry{DN: "CN=dist-list,OU=Groups,DC=testdomain,DC=local"}
	distList.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"dist-list"}},
		{Name: "gidNumber", Values: []string{"50001"}},
		{Name: "groupType", Values: []string{"2"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", distList)

	legacyA := &goLDAP.Entry{DN: "CN=legacy-a,OU=Groups,DC=testdomain,DC=local"}
	legacyA.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"legacy-a"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-2001"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", legacyA)

	legacyB := &goLDAP.Entry{DN: "CN=legacy-b,OU=Groups,DC=testdomain,DC=local"}
	legacyB.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"legacy-b"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-2002"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", legacyB)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	gids, err := d.GetUserGroups("alice")
	if err != nil {
		t.Fatalf("GetUserGroups returned error: %v", err)
	}
	if len(gids) != 1 {
		t.Fatalf("GetUserGroups gids len = %d, want %d (%v)", len(gids), 1, gids)
	}
	if gids[0] != 3001 {
		t.Fatalf("GetUserGroups gids = %v, want [3001]", gids)
	}
}

func TestGetDomainSIDCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	domainEntry := &goLDAP.Entry{DN: "DC=testdomain,DC=local"}
	domainEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "domainDNS"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", domainEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	sid, err := d.GetDomainSID()
	if err != nil {
		t.Fatalf("GetDomainSID returned error: %v", err)
	}
	if sid != "S-1-5-21-5-7-6" {
		t.Fatalf("GetDomainSID sid = %q, want %q", sid, "S-1-5-21-5-7-6")
	}
}

func TestGetComputerSIDCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	computerEntry := &goLDAP.Entry{DN: "CN=HOST1,OU=Computers,DC=testdomain,DC=local"}
	computerEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "computer"}},
		{Name: "sAMAccountName", Values: []string{"HOST1$"}},
		{Name: "dNSHostName", Values: []string{"host1.testdomain.local"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-1101"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", computerEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	sid, err := d.GetComputerSID("host1")
	if err != nil {
		t.Fatalf("GetComputerSID returned error: %v", err)
	}
	if sid != "S-1-5-21-5-7-6-1101" {
		t.Fatalf("GetComputerSID sid = %q, want %q", sid, "S-1-5-21-5-7-6-1101")
	}
}

func TestGetNetbiosNameCacheFirstNoClient(t *testing.T) {
	resetFixtureGlobalStore(t)
	defer closeFixtureGlobalStore(t)
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	crossRefEntry := &goLDAP.Entry{DN: "CN=TESTDOMAIN,CN=Partitions,CN=Configuration,DC=testdomain,DC=local"}
	crossRefEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "crossRef"}},
		{Name: "nETBIOSName", Values: []string{"TESTDOMAIN"}},
	}
	(ldapcache.Writer{}).SaveEntry("dc1.testdomain.local", crossRefEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	name, err := d.GetNetbiosName()
	if err != nil {
		t.Fatalf("GetNetbiosName returned error: %v", err)
	}
	if name != "TESTDOMAIN" {
		t.Fatalf("GetNetbiosName name = %q, want %q", name, "TESTDOMAIN")
	}
}
