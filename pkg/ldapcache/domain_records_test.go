package ldapcache

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestDomainRecordReadsAreScopedAndCancellable(t *testing.T) {
	stores := new(persist.Owner)
	store, initErr := stores.Open(t.TempDir())
	if initErr != nil {
		t.Fatal(initErr)
	}
	t.Cleanup(func() {
		if closeErr := stores.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"objectClass": {"user"}})
	if saveErr := (Writer{State: NewState(nil, stores)}).SaveProjectedEntry("fixture.invalid", entry, []string{"*"}); saveErr != nil {
		t.Fatal(saveErr)
	}
	if corruptErr := store.SetJSON(ldapObjectPrefix+"other.test:broken", "malformed foreign payload"); corruptErr != nil {
		t.Fatal(corruptErr)
	}
	calls := 0
	read := func(record ObjectRecord) error {
		calls++
		if record.DN != entry.DN {
			t.Fatal("foreign record returned")
		}
		return nil
	}
	if scopedReadErr := NewState(nil, stores).IterateDomainObjectRecordsContext(t.Context(), store, "EXAMPLE.TEST.", read); scopedReadErr != nil || calls != 1 {
		t.Fatalf("scoped read: calls=%d error=%v", calls, scopedReadErr)
	}
	if emptyDomainErr := NewState(nil, stores).IterateDomainObjectRecordsContext(t.Context(), store, "", read); emptyDomainErr == nil {
		t.Fatal("empty domain accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if scanErr := NewState(nil, stores).IterateDomainObjectRecordsContext(ctx, store, "example.test", read); !errors.Is(scanErr, context.Canceled) || calls != 1 {
		t.Fatalf("cancelled scan: calls=%d error=%v", calls, scanErr)
	}
	if record, found, readErr := NewState(nil, stores).LoadObjectRecordByDNFromStoreContext(ctx, store, entry.DN); found || record.DN != "" || !errors.Is(readErr, context.Canceled) {
		t.Fatalf("cancelled point read: %v %t %v", record, found, readErr)
	}
	other, err := persist.Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	if _, found, err := NewState(nil, stores).LoadObjectRecordByDNFromStoreContext(t.Context(), other, entry.DN); found || err != nil {
		t.Fatalf("point read escaped its store: %t %v", found, err)
	}
	if _, found, err := NewState(nil, stores).LoadObjectRecordByDNFromStoreContext(t.Context(), store, entry.DN); !found || err != nil {
		t.Fatalf("valid point read: %t %v", found, err)
	}
}

func TestEqualFoldKeyMatchesUnicodeEquivalence(t *testing.T) {
	values := []string{"SAM", "sam", "\u017fam", "K", "k", "\u212a", "I", "i", "\u0131", "\u0130", "\u03a3", "\u03c3", "\u03c2"}
	for _, a := range values {
		for _, b := range values {
			if (EqualFoldKey(a) == EqualFoldKey(b)) != strings.EqualFold(a, b) {
				t.Fatalf("fold keys disagree for %q and %q", a, b)
			}
		}
	}
}
