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
	entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{"objectClass": {"user"}})
	if err := SaveProjectedEntry("fixture.invalid", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetJSON(ldapObjectPrefix+"other.test:broken", "malformed foreign payload"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	read := func(record ObjectRecord) error {
		calls++
		if record.DN != entry.DN {
			t.Fatal("foreign record returned")
		}
		return nil
	}
	if err := IterateDomainObjectRecordsContext(t.Context(), store, "EXAMPLE.TEST.", read); err != nil || calls != 1 {
		t.Fatalf("scoped read: calls=%d error=%v", calls, err)
	}
	if err := IterateDomainObjectRecordsContext(t.Context(), store, "", read); err == nil {
		t.Fatal("empty domain accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := IterateDomainObjectRecordsContext(ctx, store, "example.test", read); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("cancelled scan: calls=%d error=%v", calls, err)
	}
	if record, found, err := LoadObjectRecordByDNFromStoreContext(ctx, store, entry.DN); found || record.DN != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled point read: %v %t %v", record, found, err)
	}
	other, err := persist.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	if _, found, err := LoadObjectRecordByDNFromStoreContext(t.Context(), other, entry.DN); found || err != nil {
		t.Fatalf("point read escaped its store: %t %v", found, err)
	}
	if _, found, err := LoadObjectRecordByDNFromStoreContext(t.Context(), store, entry.DN); !found || err != nil {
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
