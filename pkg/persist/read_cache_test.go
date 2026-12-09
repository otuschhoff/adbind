package persist

import (
	"bytes"
	"testing"
	"time"
)

func TestGetCBORReadCacheInvalidatesOnMutationExpiryAndClose(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	type record struct {
		Name  string `cbor:"name"`
		Bytes []byte `cbor:"bytes"`
	}

	orig := record{Name: "alice", Bytes: []byte{1, 2, 3, 4}}
	if err := store.SetCBOR("user:1", orig); err != nil {
		t.Fatal(err)
	}

	// First read populates readCache; second read hits readCache.
	var first, second record
	for i, dst := range []*record{&first, &second} {
		found, getErr := store.GetCBOR("user:1", dst)
		if getErr != nil || !found {
			t.Fatalf("read %d: found=%t err=%v", i, found, getErr)
		}
		if dst.Name != orig.Name || !bytes.Equal(dst.Bytes, orig.Bytes) {
			t.Fatalf("read %d: got %+v, want %+v", i, *dst, orig)
		}
	}

	// Mutating caller's returned slice must not mutate cached bytes.
	first.Bytes[0] = 99
	var third record
	if found, getErr := store.GetCBOR("user:1", &third); getErr != nil || !found || third.Bytes[0] != 1 {
		t.Fatalf("caller mutation leaked into read cache: found=%t err=%v got=%v", found, getErr, third.Bytes)
	}

	// Overwrite must invalidate cached entry.
	updated := record{Name: "bob", Bytes: []byte{9, 8, 7}}
	if err := store.SetCBOR("user:1", updated); err != nil {
		t.Fatal(err)
	}
	var afterUpdate record
	if found, getErr := store.GetCBOR("user:1", &afterUpdate); getErr != nil || !found || afterUpdate.Name != "bob" {
		t.Fatalf("stale value after SetCBOR: found=%t err=%v got=%+v", found, getErr, afterUpdate)
	}

	// Expiring entry must stop being returned once expired even when cached.
	if err := store.SetCBORWithExpiry("user:exp", updated, time.Now().Add(20*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var expRec record
	if found, getErr := store.GetCBOR("user:exp", &expRec); getErr != nil || !found {
		t.Fatalf("expected live expiring record: found=%t err=%v", found, getErr)
	}
	time.Sleep(30 * time.Millisecond)
	if found, getErr := store.GetCBOR("user:exp", &expRec); getErr != nil || found {
		t.Fatalf("expired cached record must miss: found=%t err=%v", found, getErr)
	}

	// Delete must invalidate cached entry.
	if err := store.Delete("user:1"); err != nil {
		t.Fatal(err)
	}
	if found, getErr := store.GetCBOR("user:1", &afterUpdate); getErr != nil || found {
		t.Fatalf("deleted key must miss: found=%t err=%v", found, getErr)
	}

	// Close must invalidate cache and return an error on subsequent reads.
	if err := store.SetCBOR("user:closed", updated); err != nil {
		t.Fatal(err)
	}
	if found, getErr := store.GetCBOR("user:closed", &afterUpdate); getErr != nil || !found {
		t.Fatalf("warm before close: found=%t err=%v", found, getErr)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if found, getErr := store.GetCBOR("user:closed", &afterUpdate); getErr == nil || found {
		t.Fatalf("closed store read must error: found=%t err=%v", found, getErr)
	}
}
