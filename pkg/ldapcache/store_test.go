package ldapcache

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestSaveProjectedEntriesRejectsRepeatedMembershipDescriptions(t *testing.T) {
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	if _, err := persist.InitializeGlobal(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	const member = "member"
	for _, field := range []string{member, "memberUid", "msSFU30MemberUid", "memberOf"} {
		t.Run(field, func(t *testing.T) {
			checkRepeatedMembershipAdmission(t, field)
		})
	}
}

func checkRepeatedMembershipAdmission(t *testing.T, field string) {
	t.Helper()
	const dc = "fixture.invalid"
	const dn = "CN=membership,DC=example,DC=test"
	const otherDN = "CN=other,DC=example,DC=test"
	key := strings.ToLower(field)
	values := []string{"CN=first,DC=example,DC=test", "CN=second,DC=example,DC=test"}
	projection := []string{field}
	if err := (Writer{}).SaveProjectedEntry(dc, ldap.NewEntry(dn, map[string][]string{field: values}), projection); err != nil {
		t.Fatal(err)
	}
	bad := &ldap.Entry{DN: dn, Attributes: []*ldap.EntryAttribute{
		ldap.NewEntryAttribute(field, []string{"CN=replacement,DC=example,DC=test"}),
		ldap.NewEntryAttribute(strings.ToUpper(field), nil),
	}}
	err := (Writer{}).SaveProjectedEntries(dc, []*ldap.Entry{ldap.NewEntry(otherDN, nil), bad}, projection)
	var mapping *ldapattr.MappingError
	if !errors.Is(err, ldapattr.ErrInvalidMapping) || !errors.As(err, &mapping) || mapping.Attribute != key {
		t.Fatalf("admission error = %v, want invalid mapping for %s", err, key)
	}
	rec, found, err := new(State).LoadObjectRecordByDN(dn)
	if err != nil || !found || !slices.Equal(rec.Attributes[key], values) {
		t.Fatalf("stored %s = %v, found = %t, error = %v; want %v", key, rec.Attributes[key], found, err, values)
	}
	if _, found, err := new(State).LoadObjectRecordByDN(otherDN); err != nil || found {
		t.Fatalf("preceding entry found = %t, error = %v; want rollback", found, err)
	}
}

const explicitRangeMode = "explicit range"

func TestBareProjectionReplacesCachedRangeFragments(t *testing.T) {
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	if _, err := persist.InitializeGlobal(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	for _, mode := range []string{"complete", "absent", "new range", explicitRangeMode} {
		t.Run(mode, func(t *testing.T) { checkProjectedRangeReplacement(t, mode) })
	}
}

func checkProjectedRangeReplacement(t *testing.T, mode string) {
	t.Helper()
	const dc = "fixture.invalid"
	const dn = "CN=membership,DC=example,DC=test"
	const member = "member"
	const oldRange = "member;binary;range=0-0"
	const newRange = "member;range=1-*"
	const otherRange = "memberof;range=0-*"
	const otherOption = "member;binary"
	const oldValue = "old"
	const newValue = "new"
	initial := ldap.NewEntry(dn, map[string][]string{
		"member;binary;RANGE=0-0": {oldValue}, otherRange: {"unrelated"}, otherOption: {"keep"},
	})
	if err := (Writer{}).SaveProjectedEntry(dc, initial, nil); err != nil {
		t.Fatal(err)
	}
	projection := []string{" MEMBER "}
	want := map[string][]string{otherRange: {"unrelated"}, otherOption: {"keep"}}
	reply := make(map[string][]string)
	switch mode {
	case "complete":
		reply[member] = []string{newValue}
	case "new range":
		reply[newRange] = []string{newValue}
	case explicitRangeMode:
		projection = []string{newRange}
		reply[newRange] = []string{newValue}
		want[oldRange] = []string{oldValue}
	}
	maps.Copy(want, reply)
	if err := (Writer{}).SaveProjectedEntry(dc, ldap.NewEntry(dn, reply), projection); err != nil {
		t.Fatal(err)
	}
	rec, found, err := new(State).LoadObjectRecordByDN(dn)
	if err != nil || !found {
		t.Fatalf("read cached record: found = %t, error = %v", found, err)
	}
	if !maps.EqualFunc(rec.Attributes, want, slices.Equal[[]string]) {
		t.Errorf("cached attributes = %v, want %v", rec.Attributes, want)
	}
	if _, hasExpiry := rec.AttributeExpiry[oldRange]; hasExpiry != (mode == explicitRangeMode) {
		t.Errorf("old range expiry retained = %t", hasExpiry)
	}
}

func TestLDAPCache_PersistsVariantAttrsPerDC(t *testing.T) {
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})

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
	(Writer{}).SaveEntry("dc1.example.com", entry)

	entry2 := &ldap.Entry{DN: entry.DN}
	entry2.Attributes = []*ldap.EntryAttribute{
		{Name: "cn", Values: []string{"User1"}},
		{Name: "whenChanged", Values: []string{"20260202020202.0Z"}},
	}
	(Writer{}).SaveEntry("dc2.example.com", entry2)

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
	if !slices.Equal(rec.Attributes["cn"], []string{"User1"}) {
		t.Fatalf("expected stable cn attribute")
	}
	if !slices.Equal(rec.PerDCVariant["dc1.example.com"]["whenchanged"], []string{"20260101010101.0Z"}) {
		t.Fatalf("expected dc1 whenchanged value")
	}
	if !slices.Equal(rec.PerDCVariant["dc2.example.com"]["whenchanged"], []string{"20260202020202.0Z"}) {
		t.Fatalf("expected dc2 whenchanged value")
	}
}

func TestAtomicProjectionRenameDeletionAndFreshness(t *testing.T) {
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	store, initErr := persist.InitializeGlobal(t.TempDir())
	if initErr != nil {
		t.Fatal(initErr)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	dn := "CN=old,DC=example,DC=test"
	entry := ldap.NewEntry(dn, map[string][]string{"sAMAccountName": {"old"}, "objectGUID": {"guid-one"}, "member": {"CN=member,DC=example,DC=test"}, "displayName": {"Old"}})
	if err := (Writer{}).SaveProjectedEntry("dc1", entry, nil); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for index := 0; index < 16; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if saveErr := (Writer{}).SaveProjectedEntry(fmt.Sprintf("dc%d", index), ldap.NewEntry(dn, map[string][]string{"uSNChanged": {fmt.Sprint(index)}}), nil); saveErr != nil {
				t.Error(saveErr)
			}
		}()
	}
	workers.Wait()
	record, found, err := new(State).LoadObjectRecordByDN(dn)
	if err != nil || !found || len(record.PerDCVariant) != 16 {
		t.Fatalf("concurrent metadata lost: %d %v", len(record.PerDCVariant), err)
	}
	if err := (Writer{}).SaveProjectedEntry("dc1", ldap.NewEntry(dn, map[string][]string{"displayName": {"New"}}), []string{"displayName", "member"}); err != nil {
		t.Fatal(err)
	}
	record, found, readErr := new(State).LoadObjectRecordByDN(dn)
	if readErr != nil || !found {
		t.Fatalf("load projected record: found = %t, error = %v", found, readErr)
	}
	if len(record.Attributes["member"]) != 0 || !slices.Equal(record.Attributes["displayname"], []string{"New"}) ||
		!slices.Equal(record.Attributes["samaccountname"], []string{"old"}) {
		t.Fatal("projection semantics broken")
	}
	newDN := "CN=new,DC=example,DC=test"
	if err := (Writer{}).SaveProjectedEntry("dc1", ldap.NewEntry(newDN, map[string][]string{"sAMAccountName": {"new"}, "objectGUID": {"guid-one"}}), []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := new(State).LoadObjectRecordByDN(dn); err != nil || found {
		t.Fatalf("rename retained old identity: found = %t, error = %v", found, err)
	}
	if new(State).FindDN("example.test", "samaccountname", "old") != "" || new(State).FindDN("example.test", "samaccountname", "new") != newDN || new(State).FindDN("other.test", "samaccountname", "new") != "" {
		t.Fatal("index rename/isolation broken")
	}
	if err := (Writer{}).DeleteRecord(newDN); err != nil {
		t.Fatal(err)
	}
	if new(State).FindDN("example.test", "samaccountname", "new") != "" {
		t.Fatal("deleted identity indexed")
	}
	legacy := ObjectRecord{DN: dn, Attributes: map[string][]string{"samaccountname": {"legacy"}}}
	if err := store.SetJSON("ldap:obj:v1:"+dn, legacy); err != nil {
		t.Fatal(err)
	}
	if _, found, err := new(State).LoadObjectRecordByDN(dn); err != nil || found {
		t.Fatalf("legacy nonexpiring record trusted: found = %t, error = %v", found, err)
	}
	legacy.Version = 2
	legacy.ExpiresAt = time.Now().Add(-time.Second)
	if err := store.SetJSON(keyForDN(dn), legacy); err != nil {
		t.Fatal(err)
	}
	if _, found, err := new(State).LoadObjectRecordByDN(dn); !errors.Is(err, persist.ErrCorrupt) || found {
		t.Fatalf("invalid expired record: found = %t, error = %v", found, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (Writer{}).SaveProjectedEntry("dc1", entry, nil); err == nil {
		t.Fatal("write failure swallowed")
	}
}

func TestBoundedDeletionBatchRollsBackRecordsAndIndexes(t *testing.T) {
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	dns := make([]string, 128)
	for index := range dns {
		name := fmt.Sprintf("user%03d", index)
		dns[index] = "CN=" + name + ",DC=example,DC=test"
		if err := (Writer{}).SaveProjectedEntry("dc1", ldap.NewEntry(dns[index], map[string][]string{
			"objectClass": {"user"}, "sAMAccountName": {name},
		}), nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := (Writer{}).DeleteRecords(nil); err == nil {
		t.Fatal("empty batch accepted")
	}
	if err := (Writer{}).DeleteRecords(append(append([]string(nil), dns...), dns[0])); err == nil {
		t.Fatal("oversized batch accepted")
	}
	var last ObjectRecord
	if _, err := store.GetJSON(keyForDN(dns[127]), &last); err != nil {
		t.Fatal(err)
	}
	// A valid JSON value of the wrong type fails decoding after earlier deletions.
	if err := store.SetJSON(keyForDN(dns[127]), "corrupt-record"); err != nil {
		t.Fatal(err)
	}
	if err := (Writer{}).DeleteRecords(dns); err == nil {
		t.Fatal("corrupt record did not abort batch")
	}
	for index := range 127 {
		name := fmt.Sprintf("user%03d", index)
		if new(State).FindDN("example.test", "samaccountname", name) != dns[index] {
			t.Fatal("failed batch partially removed record/index", index)
		}
	}
	if err := store.SetJSON(keyForDN(dns[127]), last); err != nil {
		t.Fatal(err)
	}
	if err := (Writer{}).DeleteRecords(dns); err != nil {
		t.Fatal(err)
	}
	for index, dn := range dns {
		if _, found, err := new(State).LoadObjectRecordByDN(dn); err != nil || found {
			t.Fatal("deleted record retained", index, err)
		}
		var indexed string
		key := ldapIndexPrefix + "example.test:samaccountname:" + fmt.Sprintf("user%03d", index)
		if found, err := store.GetJSON(key, &indexed); err != nil || found {
			t.Fatal("deleted index retained", index, err)
		}
	}
}

func TestCorruptRecordFreshnessFailsClosed(t *testing.T) {
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	dn := "CN=group,DC=example,DC=test"
	entry := ldap.NewEntry(dn, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"group"}, "gidNumber": {"1001"}, "member": {"CN=alice,DC=example,DC=test"}})
	for _, scenario := range []string{"future-update", "excessive-expiry", "wrong-dn", "legacy", "attribute-expiry"} {
		if saveErr := (Writer{}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); saveErr != nil {
			t.Fatal(saveErr)
		}
		record, found, err := new(State).LoadObjectRecordByDN(dn)
		if err != nil || !found {
			t.Fatal("valid baseline missing", err)
		}
		switch scenario {
		case "future-update":
			record.UpdatedAt = time.Now().Add(time.Hour)
		case "excessive-expiry":
			record.ExpiresAt = record.UpdatedAt.Add(2 * DefaultPolicy().TTL)
		case "wrong-dn":
			record.DN = "CN=foreign,DC=other,DC=test"
		case "legacy":
			record.Version = 1
		case "attribute-expiry":
			record.AttributeExpiry["member"] = record.ExpiresAt.Add(time.Hour)
		}
		if writeErr := store.SetJSON(keyForDN(dn), record); writeErr != nil {
			t.Fatal(writeErr)
		}
		actual, found, err := new(State).LoadObjectRecordByDN(dn)
		corrupt := scenario != "legacy"
		if corrupt && !errors.Is(err, persist.ErrCorrupt) {
			t.Fatalf("corrupt read did not signal incomplete data: %s %v", scenario, err)
		}
		if !corrupt && err != nil {
			t.Fatal(err)
		}
		if found || actual.DN != "" {
			t.Fatalf("corrupt or unsupported record accepted: %s", scenario)
		}
		count := 0
		err = new(State).IterateObjectRecords(func(ObjectRecord) error { count++; return nil })
		if count != 0 || (corrupt && !errors.Is(err, persist.ErrCorrupt)) || (!corrupt && err != nil) {
			t.Fatalf("corrupt iteration: %s count=%d err=%v", scenario, count, err)
		}
		if scenario == "attribute-expiry" {
			if err := (Writer{}).SaveProjectedEntry("dc.example.test", ldap.NewEntry(dn, map[string][]string{"displayName": {"updated"}}), []string{"displayName"}); err != nil {
				t.Fatal(err)
			}
			actual, found, readErr := new(State).LoadObjectRecordByDN(dn)
			if readErr != nil || !found {
				t.Fatalf("load updated record: found = %t, error = %v", found, readErr)
			}
			if len(actual.Attributes["member"]) != 0 {
				t.Fatal("unrelated update renewed corrupt membership")
			}
		}
	}
}

func TestCacheCapsAndPartialUpdateDoesNotRenewMembership(t *testing.T) {
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	store, initErr := persist.InitializeGlobal(t.TempDir())
	if initErr != nil {
		t.Fatal(initErr)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	state := new(State)
	writer := Writer{State: state}
	if err := state.ConfigurePolicy(Policy{TTL: time.Minute, MaxEntries: 3, MaxBytes: 8192, MaxRecordBytes: 1024}); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 20; index++ {
		writer.SaveEntry("dc1", ldap.NewEntry(fmt.Sprintf("CN=user%d,DC=example,DC=test", index), map[string][]string{"objectClass": {"user"}, "sAMAccountName": {fmt.Sprint(index)}}))
	}
	if count, err := store.CountPrefix(ldapObjectPrefix); err != nil || count != 3 {
		t.Fatalf("cache entries=%d, error=%v", count, err)
	}
	large := ldap.NewEntry("CN=large,DC=example,DC=test", map[string][]string{"member": {strings.Repeat("a", 2048)}})
	if err := writer.SaveProjectedEntry("dc1", large, nil); err == nil {
		t.Fatal("oversized record accepted")
	}
	if count, err := store.CountPrefix(ldapObjectPrefix); err != nil || count != 3 {
		t.Fatalf("failed admission changed records: count=%d, error=%v", count, err)
	}
	dn := "CN=group,DC=example,DC=test"
	writer.SaveEntry("dc1", ldap.NewEntry(dn, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"group"}, "member": {"alice"}}))
	record, found, readErr := state.LoadObjectRecordByDN(dn)
	if readErr != nil || !found {
		t.Fatalf("load group record: found = %t, error = %v", found, readErr)
	}
	record.AttributeExpiry["member"] = time.Now().Add(-time.Second)
	if err := store.SetJSONWithExpiry(keyForDN(dn), record, record.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if err := writer.SaveProjectedEntry("dc1", ldap.NewEntry(dn, map[string][]string{"displayName": {"new"}}), []string{"displayName"}); err != nil {
		t.Fatal(err)
	}
	record, found, readErr = state.LoadObjectRecordByDN(dn)
	if readErr != nil || !found {
		t.Fatalf("load updated group record: found = %t, error = %v", found, readErr)
	}
	if len(record.Attributes["member"]) != 0 {
		t.Fatal("partial update renewed stale membership")
	}
}
