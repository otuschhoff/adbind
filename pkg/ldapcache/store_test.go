package ldapcache

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestLDAPCache_PersistsVariantAttrsPerDC(t *testing.T) {
	defer persist.CloseGlobal()

	tempDir := t.TempDir()
	_, err := persist.InitializeGlobal(filepath.Join(tempDir, "badger"))
	if err != nil {
		t.Fatalf("init persist: %v", err)
	}

	entry := &ldap.Entry{DN: "CN=User1,DC=example,DC=com"}
	entry.Attributes = []*ldap.EntryAttribute{
		{Name: "cn", Values: []string{"User1"}},
		{Name: "whenChanged", Values: []string{"20260101010101.0Z"}},
	}
	SaveEntry("dc1.example.com", entry)

	entry2 := &ldap.Entry{DN: entry.DN}
	entry2.Attributes = []*ldap.EntryAttribute{
		{Name: "cn", Values: []string{"User1"}},
		{Name: "whenChanged", Values: []string{"20260202020202.0Z"}},
	}
	SaveEntry("dc2.example.com", entry2)

	store := persist.Global()
	if store == nil {
		t.Fatalf("expected global store")
	}

	var rec ObjectRecord
	found, err := store.GetJSON(keyForDN(entry.DN), &rec)
	if err != nil {
		t.Fatalf("get record: %v", err)
	}
	if !found {
		t.Fatalf("expected record")
	}
	if rec.Attributes["cn"][0] != "User1" {
		t.Fatalf("expected stable cn attribute")
	}
	if rec.PerDCVariant["dc1.example.com"]["whenchanged"][0] != "20260101010101.0Z" {
		t.Fatalf("expected dc1 whenchanged value")
	}
	if rec.PerDCVariant["dc2.example.com"]["whenchanged"][0] != "20260202020202.0Z" {
		t.Fatalf("expected dc2 whenchanged value")
	}
}

func TestAtomicProjectionRenameDeletionAndFreshness(t *testing.T) {
	persist.CloseGlobal()
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persist.CloseGlobal() })
	dn := "CN=old,DC=example,DC=test"
	entry := ldap.NewEntry(dn, map[string][]string{"sAMAccountName": {"old"}, "objectGUID": {"guid-one"}, "member": {"CN=member,DC=example,DC=test"}, "displayName": {"Old"}})
	if err := SaveProjectedEntry("dc1", entry, nil); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for index := 0; index < 16; index++ {
		index := index
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := SaveProjectedEntry(fmt.Sprintf("dc%d", index), ldap.NewEntry(dn, map[string][]string{"uSNChanged": {fmt.Sprint(index)}}), nil); err != nil {
				t.Error(err)
			}
		}()
	}
	workers.Wait()
	record, found, err := LoadObjectRecordByDN(dn)
	if err != nil || !found || len(record.PerDCVariant) != 16 {
		t.Fatalf("concurrent metadata lost: %d %v", len(record.PerDCVariant), err)
	}
	if err := SaveProjectedEntry("dc1", ldap.NewEntry(dn, map[string][]string{"displayName": {"New"}}), []string{"displayName", "member"}); err != nil {
		t.Fatal(err)
	}
	record, _, _ = LoadObjectRecordByDN(dn)
	if len(record.Attributes["member"]) != 0 || record.Attributes["displayname"][0] != "New" || record.Attributes["samaccountname"][0] != "old" {
		t.Fatal("projection semantics broken")
	}
	newDN := "CN=new,DC=example,DC=test"
	if err := SaveProjectedEntry("dc1", ldap.NewEntry(newDN, map[string][]string{"sAMAccountName": {"new"}, "objectGUID": {"guid-one"}}), []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := LoadObjectRecordByDN(dn); found {
		t.Fatal("rename retained old identity")
	}
	if FindDN("example.test", "samaccountname", "old") != "" || FindDN("example.test", "samaccountname", "new") != newDN || FindDN("other.test", "samaccountname", "new") != "" {
		t.Fatal("index rename/isolation broken")
	}
	if err := DeleteRecord(newDN); err != nil {
		t.Fatal(err)
	}
	if FindDN("example.test", "samaccountname", "new") != "" {
		t.Fatal("deleted identity indexed")
	}
	legacy := ObjectRecord{DN: dn, Attributes: map[string][]string{"samaccountname": {"legacy"}}}
	if err := store.SetJSON("ldap:obj:v1:"+dn, legacy); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := LoadObjectRecordByDN(dn); found {
		t.Fatal("legacy nonexpiring record trusted")
	}
	legacy.Version = 2
	legacy.ExpiresAt = time.Now().Add(-time.Second)
	if err := store.SetJSON(keyForDN(dn), legacy); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := LoadObjectRecordByDN(dn); found {
		t.Fatal("expired record trusted")
	}
	store.Close()
	if err := SaveProjectedEntry("dc1", entry, nil); err == nil {
		t.Fatal("write failure swallowed")
	}
}

func TestCorruptRecordFreshnessFailsClosed(t *testing.T) {
	persist.CloseGlobal()
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persist.CloseGlobal() })
	dn := "CN=group,DC=example,DC=test"
	entry := ldap.NewEntry(dn, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"group"}, "gidNumber": {"1001"}, "member": {"CN=alice,DC=example,DC=test"}})
	for _, scenario := range []string{"future-update", "excessive-expiry", "wrong-dn", "legacy", "attribute-expiry"} {
		if err := SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
			t.Fatal(err)
		}
		record, found, err := LoadObjectRecordByDN(dn)
		if err != nil || !found {
			t.Fatal("valid baseline missing", err)
		}
		switch scenario {
		case "future-update":
			record.UpdatedAt = time.Now().Add(time.Hour)
		case "excessive-expiry":
			record.ExpiresAt = record.UpdatedAt.Add(2 * CurrentPolicy().TTL)
		case "wrong-dn":
			record.DN = "CN=foreign,DC=other,DC=test"
		case "legacy":
			record.Version = 1
		case "attribute-expiry":
			record.AttributeExpiry["member"] = record.ExpiresAt.Add(time.Hour)
		}
		if err := store.SetJSON(keyForDN(dn), record); err != nil {
			t.Fatal(err)
		}
		actual, found, err := LoadObjectRecordByDN(dn)
		if err != nil {
			t.Fatal(err)
		}
		if scenario != "attribute-expiry" {
			if found {
				t.Fatalf("corrupt record accepted: %s", scenario)
			}
			count := 0
			if err := IterateObjectRecords(func(ObjectRecord) error { count++; return nil }); err != nil || count != 0 {
				t.Fatalf("corrupt iteration: %s count=%d err=%v", scenario, count, err)
			}
		} else {
			if !found || len(actual.Attributes["member"]) != 0 {
				t.Fatal("invalid attribute freshness accepted")
			}
			if err := SaveProjectedEntry("dc.example.test", ldap.NewEntry(dn, map[string][]string{"displayName": {"updated"}}), []string{"displayName"}); err != nil {
				t.Fatal(err)
			}
			actual, _, _ = LoadObjectRecordByDN(dn)
			if len(actual.Attributes["member"]) != 0 {
				t.Fatal("unrelated update renewed corrupt membership")
			}
		}
	}
}

func TestCacheCapsAndPartialUpdateDoesNotRenewMembership(t *testing.T) {
	persist.CloseGlobal()
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persist.CloseGlobal() })
	prior := CurrentPolicy()
	if err := ConfigurePolicy(Policy{TTL: time.Minute, MaxEntries: 3, MaxBytes: 8192, MaxRecordBytes: 1024}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ConfigurePolicy(prior) })
	for index := 0; index < 20; index++ {
		SaveEntry("dc1", ldap.NewEntry(fmt.Sprintf("CN=user%d,DC=example,DC=test", index), map[string][]string{"objectClass": {"user"}, "sAMAccountName": {fmt.Sprint(index)}}))
	}
	if count, _ := store.CountPrefix(ldapObjectPrefix); count != 3 {
		t.Fatalf("cache entries=%d", count)
	}
	large := ldap.NewEntry("CN=large,DC=example,DC=test", map[string][]string{"member": {strings.Repeat("a", 2048)}})
	if err := SaveProjectedEntry("dc1", large, nil); err == nil {
		t.Fatal("oversized record accepted")
	}
	if count, _ := store.CountPrefix(ldapObjectPrefix); count != 3 {
		t.Fatal("failed admission changed records")
	}
	dn := "CN=group,DC=example,DC=test"
	SaveEntry("dc1", ldap.NewEntry(dn, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"group"}, "member": {"alice"}}))
	record, _, _ := LoadObjectRecordByDN(dn)
	record.AttributeExpiry["member"] = time.Now().Add(-time.Second)
	if err := store.SetJSONWithExpiry(keyForDN(dn), record, record.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if err := SaveProjectedEntry("dc1", ldap.NewEntry(dn, map[string][]string{"displayName": {"new"}}), []string{"displayName"}); err != nil {
		t.Fatal(err)
	}
	record, _, _ = LoadObjectRecordByDN(dn)
	if len(record.Attributes["member"]) != 0 {
		t.Fatal("partial update renewed stale membership")
	}
}
