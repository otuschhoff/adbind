package persist

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestGetCBORReadCacheInvalidatesOnMutationExpiryAndClose(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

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
	// Use a generous TTL so slow Windows bbolt fsyncs do not expire the entry
	// before the live-read assertion runs.
	expiry := time.Now().Add(300 * time.Millisecond)
	if err := store.SetCBORWithExpiry("user:exp", updated, expiry); err != nil {
		t.Fatal(err)
	}
	var expRec record
	if found, getErr := store.GetCBOR("user:exp", &expRec); getErr != nil || !found {
		t.Fatalf("expected live expiring record: found=%t err=%v", found, getErr)
	}
	time.Sleep(time.Until(expiry) + 50*time.Millisecond)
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

func TestGetCBORNegativeCacheInvalidationAndBounds(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	type record struct {
		Name string `cbor:"name"`
	}

	// First miss populates the negative cache; second miss hits it.
	var dst record
	for i := range 2 {
		found, getErr := store.GetCBOR("user:absent", &dst)
		if getErr != nil || found {
			t.Fatalf("miss %d: found=%t err=%v", i, found, getErr)
		}
	}
	if _, state := store.readCache.lookup(store.Revision(), "user:absent"); state != readCacheAbsent {
		t.Fatalf("expected readCacheAbsent for repeated miss, got state=%d", state)
	}

	// Writing the key must invalidate the negative cache entry.
	if err := store.SetCBOR("user:absent", record{Name: "appeared"}); err != nil {
		t.Fatal(err)
	}
	if found, getErr := store.GetCBOR("user:absent", &dst); getErr != nil || !found || dst.Name != "appeared" {
		t.Fatalf("negative cache masked newly written key: found=%t err=%v got=%+v", found, getErr, dst)
	}

	// Negative cache must stay bounded by readCacheMaxMissing.
	for i := range readCacheMaxMissing + 50 {
		key := fmt.Sprintf("user:missing:%04d", i)
		if found, getErr := store.GetCBOR(key, &dst); getErr != nil || found {
			t.Fatalf("missing key %s: found=%t err=%v", key, found, getErr)
		}
	}
	store.readCache.mu.RLock()
	missCount := len(store.readCache.missing)
	missBytes := store.readCache.missBytes
	store.readCache.mu.RUnlock()
	if missCount > readCacheMaxMissing || missBytes > readCacheMaxMissBytes {
		t.Fatalf("negative cache exceeded bounds: count=%d bytes=%d", missCount, missBytes)
	}

	// Close must invalidate the negative cache and cause subsequent reads to error.
	if found, getErr := store.GetCBOR("user:absent-before-close", &dst); getErr != nil || found {
		t.Fatalf("pre-close miss: found=%t err=%v", found, getErr)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if found, getErr := store.GetCBOR("user:absent-before-close", &dst); getErr == nil || found {
		t.Fatalf("closed store negative-cached read must error: found=%t err=%v", found, getErr)
	}
}

func TestStoreReadCacheRejectsStaleRevisionAndOversizedKey(t *testing.T) {
	var cache storeReadCache
	expiry := time.Now().Add(time.Minute)

	cache.put(4, "fresh", expiry, []byte("new"))
	cache.put(2, "stale", expiry, []byte("old"))
	cache.putMissing(2, "stale-miss")

	rec, state := cache.lookup(4, "fresh")
	if state != readCacheHit || string(rec.body) != "new" {
		t.Fatalf("stale revision rolled back newer cache: state=%d body=%q", state, rec.body)
	}
	if _, staleState := cache.lookup(2, "stale"); staleState != readCacheMiss {
		t.Fatalf("stale revision was cached: state=%d", staleState)
	}

	oversizedKey := string(make([]byte, readCacheMaxBytes+1))
	cache.put(4, oversizedKey, expiry, []byte("x"))
	if _, bigState := cache.lookup(4, oversizedKey); bigState != readCacheMiss {
		t.Fatalf("oversized key bypassed byte budget: state=%d", bigState)
	}
}

func TestStoreReadCacheOverwriteRespectsByteBudget(t *testing.T) {
	var cache storeReadCache
	expiry := time.Now().Add(time.Minute)
	small := []byte("x")
	large := make([]byte, readCacheMaxValue)

	// Fill near readCacheMaxBytes, then overwrite an existing small key with
	// a max-sized value; c.bytes must never exceed readCacheMaxBytes.
	cache.put(2, "k0", expiry, small)
	for i := 1; i <= 16; i++ {
		cache.put(2, fmt.Sprintf("k%02d", i), expiry, large)
	}
	cache.put(2, "k0", expiry, large)
	if cache.bytes > readCacheMaxBytes {
		t.Fatalf("cache.bytes = %d after overwrite, want <= %d", cache.bytes, readCacheMaxBytes)
	}
}
