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

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

func TestSaveProjectedEntriesRejectsRepeatedMembershipDescriptions(t *testing.T) {
	stores := new(persist.Owner)
	if _, err := stores.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	const member = "member"
	for _, field := range []string{member, "memberUid", "msSFU30MemberUid", "memberOf"} {
		t.Run(field, func(t *testing.T) {
			checkRepeatedMembershipAdmission(t, NewState(nil, stores), field)
		})
	}
}

func checkRepeatedMembershipAdmission(t *testing.T, state *State, field string) {
	t.Helper()
	const dc = "fixture.invalid"
	const dn = "CN=membership,DC=example,DC=test"
	const otherDN = "CN=other,DC=example,DC=test"
	key := strings.ToLower(field)
	values := []string{"CN=first,DC=example,DC=test", "CN=second,DC=example,DC=test"}
	projection := []string{field}
	if err := (Writer{State: state}).SaveProjectedEntry(dc, ldap.NewEntry(dn, map[string][]string{field: values}), projection); err != nil {
		t.Fatal(err)
	}
	bad := &ldap.Entry{DN: dn, Attributes: []*ldap.EntryAttribute{
		ldap.NewEntryAttribute(field, []string{"CN=replacement,DC=example,DC=test"}),
		ldap.NewEntryAttribute(strings.ToUpper(field), nil),
	}}
	err := (Writer{State: state}).SaveProjectedEntries(dc, []*ldap.Entry{ldap.NewEntry(otherDN, nil), bad}, projection)
	var mapping *ldapattr.MappingError
	if !errors.Is(err, ldapattr.ErrInvalidMapping) || !errors.As(err, &mapping) || mapping.Attribute != key {
		t.Fatalf("admission error = %v, want invalid mapping for %s", err, key)
	}
	rec, found, err := state.LoadObjectRecordByDN(dn)
	if err != nil || !found || !slices.Equal(rec.Attributes[key], values) {
		t.Fatalf("stored %s = %v, found = %t, error = %v; want %v", key, rec.Attributes[key], found, err, values)
	}
	if _, found, err := state.LoadObjectRecordByDN(otherDN); err != nil || found {
		t.Fatalf("preceding entry found = %t, error = %v; want rollback", found, err)
	}
}

const explicitRangeMode = "explicit range"

func TestBareProjectionReplacesCachedRangeFragments(t *testing.T) {
	stores := new(persist.Owner)
	if _, err := stores.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, mode := range []string{"complete", "absent", "new range", explicitRangeMode} {
		t.Run(mode, func(t *testing.T) { checkProjectedRangeReplacement(t, NewState(nil, stores), mode) })
	}
}

func checkProjectedRangeReplacement(t *testing.T, state *State, mode string) {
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
	if err := (Writer{State: state}).SaveProjectedEntry(dc, initial, nil); err != nil {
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
	if err := (Writer{State: state}).SaveProjectedEntry(dc, ldap.NewEntry(dn, reply), projection); err != nil {
		t.Fatal(err)
	}
	rec, found, err := state.LoadObjectRecordByDN(dn)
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
	tempDir := t.TempDir()
	stores := new(persist.Owner)
	_, err := stores.Open(filepath.Join(tempDir, "badger"))
	if err != nil {
		t.Fatalf("init persist: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := stores.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	entry := &ldap.Entry{DN: "CN=User1,DC=example,DC=com"}
	entry.Attributes = []*ldap.EntryAttribute{
		{Name: "cn", Values: []string{"User1"}},
		{Name: "whenChanged", Values: []string{"20260101010101.0Z"}},
	}
	(Writer{State: NewState(nil, stores)}).SaveEntry("dc1.example.com", entry)

	entry2 := &ldap.Entry{DN: entry.DN}
	entry2.Attributes = []*ldap.EntryAttribute{
		{Name: "cn", Values: []string{"User1"}},
		{Name: "whenChanged", Values: []string{"20260202020202.0Z"}},
	}
	(Writer{State: NewState(nil, stores)}).SaveEntry("dc2.example.com", entry2)

	store := stores.Active()
	if store == nil {
		t.Fatalf("expected global store")
	}

	var rec ObjectRecord
	found, err := store.GetCBOR(keyForDN(entry.DN), &rec)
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
	stores := new(persist.Owner)
	store, initErr := stores.Open(t.TempDir())
	if initErr != nil {
		t.Fatal(initErr)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	dn := "CN=old,DC=example,DC=test"
	entry := ldap.NewEntry(dn, map[string][]string{"sAMAccountName": {"old"}, "objectGUID": {"guid-one"}, "member": {"CN=member,DC=example,DC=test"}, "displayName": {"Old"}})
	if err := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry("dc1", entry, nil); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for index := 0; index < 16; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if saveErr := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry(fmt.Sprintf("dc%d", index), ldap.NewEntry(dn, map[string][]string{"uSNChanged": {fmt.Sprint(index)}}), nil); saveErr != nil {
				t.Error(saveErr)
			}
		}()
	}
	workers.Wait()
	record, found, err := NewState(nil, stores).LoadObjectRecordByDN(dn)
	if err != nil || !found || len(record.PerDCVariant) != 16 {
		t.Fatalf("concurrent metadata lost: %d %v", len(record.PerDCVariant), err)
	}
	if err := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry("dc1", ldap.NewEntry(dn, map[string][]string{"displayName": {"New"}}), []string{"displayName", "member"}); err != nil {
		t.Fatal(err)
	}
	record, found, readErr := NewState(nil, stores).LoadObjectRecordByDN(dn)
	if readErr != nil || !found {
		t.Fatalf("load projected record: found = %t, error = %v", found, readErr)
	}
	if len(record.Attributes["member"]) != 0 || !slices.Equal(record.Attributes["displayname"], []string{"New"}) ||
		!slices.Equal(record.Attributes["samaccountname"], []string{"old"}) {
		t.Fatal("projection semantics broken")
	}
	newDN := "CN=new,DC=example,DC=test"
	if err := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry("dc1", ldap.NewEntry(newDN, map[string][]string{"sAMAccountName": {"new"}, "objectGUID": {"guid-one"}}), []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := NewState(nil, stores).LoadObjectRecordByDN(dn); err != nil || found {
		t.Fatalf("rename retained old identity: found = %t, error = %v", found, err)
	}
	if NewState(nil, stores).FindDN("example.test", "samaccountname", "old") != "" || NewState(nil, stores).FindDN("example.test", "samaccountname", "new") != newDN || NewState(nil, stores).FindDN("other.test", "samaccountname", "new") != "" {
		t.Fatal("index rename/isolation broken")
	}
	if err := (Writer{State: NewState(nil, stores)}).DeleteRecord(newDN); err != nil {
		t.Fatal(err)
	}
	if NewState(nil, stores).FindDN("example.test", "samaccountname", "new") != "" {
		t.Fatal("deleted identity indexed")
	}
	legacy := ObjectRecord{DN: dn, Attributes: map[string][]string{"samaccountname": {"legacy"}}}
	if err := store.SetCBOR("ldap:obj:v1:"+dn, legacy); err != nil {
		t.Fatal(err)
	}
	if _, found, err := NewState(nil, stores).LoadObjectRecordByDN(dn); err != nil || found {
		t.Fatalf("legacy nonexpiring record trusted: found = %t, error = %v", found, err)
	}
	legacy.Version = 2
	legacy.ExpiresAt = time.Now().Add(-time.Second)
	if err := store.SetCBOR(keyForDN(dn), legacy); err != nil {
		t.Fatal(err)
	}
	if _, found, err := NewState(nil, stores).LoadObjectRecordByDN(dn); !errors.Is(err, persist.ErrCorrupt) || found {
		t.Fatalf("invalid expired record: found = %t, error = %v", found, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry("dc1", entry, nil); err == nil {
		t.Fatal("write failure swallowed")
	}
}

func TestBoundedDeletionBatchRollsBackRecordsAndIndexes(t *testing.T) {
	stores := new(persist.Owner)
	store, err := stores.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	dns := make([]string, 128)
	for index := range dns {
		name := fmt.Sprintf("user%03d", index)
		dns[index] = "CN=" + name + ",DC=example,DC=test"
		if err := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry("dc1", ldap.NewEntry(dns[index], map[string][]string{
			"objectClass": {"user"}, "sAMAccountName": {name},
		}), nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := (Writer{State: NewState(nil, stores)}).DeleteRecords(nil); err == nil {
		t.Fatal("empty batch accepted")
	}
	if err := (Writer{State: NewState(nil, stores)}).DeleteRecords(append(append([]string(nil), dns...), dns[0])); err == nil {
		t.Fatal("oversized batch accepted")
	}
	var last ObjectRecord
	if _, err := store.GetCBOR(keyForDN(dns[127]), &last); err != nil {
		t.Fatal(err)
	}
	// A valid CBOR value of the wrong type fails decoding after earlier deletions.
	if err := store.SetCBOR(keyForDN(dns[127]), "corrupt-record"); err != nil {
		t.Fatal(err)
	}
	if err := (Writer{State: NewState(nil, stores)}).DeleteRecords(dns); err == nil {
		t.Fatal("corrupt record did not abort batch")
	}
	for index := range 127 {
		name := fmt.Sprintf("user%03d", index)
		if NewState(nil, stores).FindDN("example.test", "samaccountname", name) != dns[index] {
			t.Fatal("failed batch partially removed record/index", index)
		}
	}
	if err := store.SetCBOR(keyForDN(dns[127]), last); err != nil {
		t.Fatal(err)
	}
	if err := (Writer{State: NewState(nil, stores)}).DeleteRecords(dns); err != nil {
		t.Fatal(err)
	}
	for index, dn := range dns {
		if _, found, err := NewState(nil, stores).LoadObjectRecordByDN(dn); err != nil || found {
			t.Fatal("deleted record retained", index, err)
		}
		var indexed string
		key := ldapIndexPrefix + "example.test:samaccountname:" + fmt.Sprintf("user%03d", index)
		if found, err := store.GetCBOR(key, &indexed); err != nil || found {
			t.Fatal("deleted index retained", index, err)
		}
	}
}

func TestLoadObjectRecordByDNKeyValidation(t *testing.T) {
	t.Parallel()

	const dn = "CN=Alice,DC=example,DC=test"
	for _, tt := range []struct {
		name     string
		storedDN string
		corrupt  bool
	}{
		{name: "exact DN after trimming", storedDN: "  " + dn + "  "},
		{name: "same key with different case", storedDN: "cn=alice,dc=EXAMPLE,dc=TEST"},
		{name: "different DN under the requested key", storedDN: "CN=Bob,DC=example,DC=test", corrupt: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			owner := new(persist.Owner)
			store, err := owner.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := owner.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			state := NewState(nil, owner)
			now := time.Now()
			record := ObjectRecord{Version: 2, DN: tt.storedDN, UpdatedAt: now, ExpiresAt: now.Add(time.Minute)}
			if writeErr := store.SetCBOR(keyForDN(dn), record); writeErr != nil {
				t.Fatal(writeErr)
			}
			got, found, err := state.LoadObjectRecordByDN(" " + dn + " ")
			if tt.corrupt {
				if found || !errors.Is(err, persist.ErrCorrupt) {
					t.Fatalf("mismatched DN accepted: found=%t err=%v", found, err)
				}
			} else if err != nil || !found || got.DN != tt.storedDN {
				t.Fatalf("record not preserved: DN=%q found=%t err=%v", got.DN, found, err)
			}
		})
	}
}

func TestCorruptRecordFreshnessFailsClosed(t *testing.T) {
	stores := new(persist.Owner)
	store, err := stores.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	dn := "CN=group,DC=example,DC=test"
	entry := ldap.NewEntry(dn, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"group"}, "gidNumber": {"1001"}, "member": {"CN=alice,DC=example,DC=test"}})
	for _, scenario := range []string{"future-update", "excessive-expiry", "wrong-dn", "legacy", "attribute-expiry"} {
		if saveErr := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); saveErr != nil {
			t.Fatal(saveErr)
		}
		record, found, err := NewState(nil, stores).LoadObjectRecordByDN(dn)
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
		if writeErr := store.SetCBOR(keyForDN(dn), record); writeErr != nil {
			t.Fatal(writeErr)
		}
		actual, found, err := NewState(nil, stores).LoadObjectRecordByDN(dn)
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
		err = NewState(nil, stores).IterateObjectRecords(func(ObjectRecord) error { count++; return nil })
		if count != 0 || (corrupt && !errors.Is(err, persist.ErrCorrupt)) || (!corrupt && err != nil) {
			t.Fatalf("corrupt iteration: %s count=%d err=%v", scenario, count, err)
		}
		if scenario == "attribute-expiry" {
			if err := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", ldap.NewEntry(dn, map[string][]string{"displayName": {"updated"}}), []string{"displayName"}); err != nil {
				t.Fatal(err)
			}
			actual, found, readErr := NewState(nil, stores).LoadObjectRecordByDN(dn)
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
	stores := new(persist.Owner)
	store, initErr := stores.Open(t.TempDir())
	if initErr != nil {
		t.Fatal(initErr)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	state := NewState(nil, stores)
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
	if err := store.SetCBORWithExpiry(keyForDN(dn), record, record.ExpiresAt); err != nil {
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
