package ldapcache

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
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
	const objectClass = "objectClass"
	const userClass = "user"
	attributes := map[string][]string{objectClass: {userClass}}
	entry := ldap.NewEntry(`CN=alice,DC=\65XAMPLE,DC=TEST`, attributes)
	// This valid record shares the storage prefix but not the DN's domain.
	neighbor := ldap.NewEntry("CN=bob,DC=example,DC=test:other", attributes)
	// Key normalization trims the final nonbreaking space; the legacy DN
	// scope check does not. A valid key is not enough to admit this row.
	const paddedDN = "CN=carol,DC=example,DC=test\u00a0"
	state := NewState(nil, stores)
	writer := Writer{State: state, store: nil, Health: nil}
	for _, row := range []*ldap.Entry{entry, neighbor} {
		if saveErr := writer.SaveProjectedEntry("fixture.invalid", row, []string{"*"}); saveErr != nil {
			t.Fatal(saveErr)
		}
		copyFixtureRecordWithDN(t, store, entry.DN, paddedDN)
	}
	if corruptErr := store.SetCBOR(ldapObjectPrefix+"other.test:broken", "malformed foreign payload"); corruptErr != nil {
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
	other, openErr := persist.Open(nil, t.TempDir())
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() { _ = other.Close() })
	if _, found, err := NewState(nil, stores).LoadObjectRecordByDNFromStoreContext(t.Context(), other, entry.DN); found || err != nil {
		t.Fatalf("point read escaped its store: %t %v", found, err)
	}
	if _, found, err := NewState(nil, stores).LoadObjectRecordByDNFromStoreContext(t.Context(), store, entry.DN); !found || err != nil {
		t.Fatalf("valid point read: %t %v", found, err)
	}
	if err := store.SetCBOR(keyForDN(neighbor.DN), "corrupt prefix neighbor"); err != nil {
		t.Fatal(err)
	}
	if scanErr := state.IterateDomainObjectRecordsContext(t.Context(), store, "example.test", read); !errors.Is(scanErr, persist.ErrCorrupt) {
		t.Fatalf("prefix neighbor corruption did not abort the scan: %v", scanErr)
	}
}

func copyFixtureRecordWithDN(t *testing.T, store *persist.Store, sourceDN, dn string) {
	t.Helper()
	var row ObjectRecord
	if found, err := store.GetCBOR(keyForDN(sourceDN), &row); !found || err != nil {
		t.Fatalf("read fixture row: found=%t err=%v", found, err)
	}
	row.DN = dn
	if err := store.SetCBOR(keyForDN(dn), row); err != nil {
		t.Fatal(err)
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
