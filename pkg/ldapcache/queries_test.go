package ldapcache

import (
	"bytes"
	"testing"
	"time"

	"github.com/otuschhoff/ldap/v3"
)

func TestQueryCacheRecencyExpiryAndRevision(t *testing.T) {
	t.Parallel()
	now := time.Unix(10, 0)
	cache := requireQueryCache(t, Policy{MaxEntries: 2}, func() time.Time { return now })
	first, second, third := [32]byte{1}, [32]byte{2}, [32]byte{3}
	snapshot := QuerySnapshot{Result: &ldap.SearchResult{}}
	revision := cache.Revision()
	put := func(key [32]byte, ttl time.Duration) {
		t.Helper()
		if stored, gotRevision, err := cache.Put(key, [32]byte{}, snapshot, ttl, revision); err != nil || !stored || gotRevision != revision {
			t.Fatalf("store %d: stored=%t, revision=%d, error=%v", key[0], stored, gotRevision, err)
		}
	}
	put(first, time.Second)
	put(second, time.Hour)
	if _, ok := cache.Get(first); !ok {
		t.Fatal("first snapshot not found")
	}
	put(third, time.Hour)
	if _, ok := cache.Get(second); ok {
		t.Fatal("cache retained the oldest snapshot")
	}
	now = now.Add(time.Second)
	if stats := cache.Stats(); stats.Entries != 1 || stats.Expired != 1 || stats.Evictions != 1 {
		t.Fatalf("unexpected usage after prune: %+v", stats)
	}
	cache.Clear()
	if stored, returned, err := cache.Put(first, [32]byte{}, snapshot, time.Second, revision); err != nil || stored || returned != revision {
		t.Fatalf("clear did not fence stale fill: stored=%t, revision=%d, error=%v", stored, returned, err)
	}
	if cache.Revision() == revision {
		t.Fatal("clear did not advance the cache revision")
	}
}

func querySnapshot(value string) QuerySnapshot {
	return QuerySnapshot{
		Result:     &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=group,DC=example,DC=test", map[string][]string{"member": {value}})}},
		Projection: []string{"member"}, Reusable: true,
	}
}

func requireQueryCache(t *testing.T, policy Policy, now func() time.Time) *QueryCache {
	t.Helper()
	cache, err := NewQueryCache(policy, now)
	if err != nil {
		t.Fatal(err)
	}
	if cache == nil {
		t.Fatal("query cache constructor returned nil")
	}
	return cache
}

func TestQueryMemoryCombinedEntryByteAndRecordLimits(t *testing.T) {
	cache, err := NewQueryCache(Policy{MaxEntries: 3, MaxBytes: 4096, MaxRecordBytes: 2048}, nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := [32]byte{1}
	for i := byte(0); i < 20; i++ {
		inserted, _, putErr := cache.Put([32]byte{i}, scope, querySnapshot("CN=alice,DC=example,DC=test"), time.Minute, cache.Revision())
		if putErr != nil || !inserted {
			t.Fatal(inserted, putErr)
		}
		stats := cache.Stats()
		if stats.Entries > 3 || stats.Bytes > 4096 {
			t.Fatal("result/index budget exceeded", stats)
		}
	}
	if cache.Stats().Evictions != 19 || cache.Stats().Entries != 2 {
		t.Fatal(cache.Stats())
	}
	large := querySnapshot(string(bytes.Repeat([]byte{'x'}, 3000)))
	if stored, _, putErr := cache.Put([32]byte{99}, scope, large, time.Minute, cache.Revision()); stored || putErr != nil {
		t.Fatal("oversized cache record admitted", stored, putErr)
	}
	if cache.Stats().Rejected != 1 {
		t.Fatal("oversize bypass was not observable")
	}
	byteLimited, err := NewQueryCache(Policy{MaxEntries: 100, MaxBytes: 4096, MaxRecordBytes: 4096}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := byte(0); i < 10; i++ {
		_, _, err := byteLimited.Put([32]byte{i}, [32]byte{i}, querySnapshot(string(bytes.Repeat([]byte{'x'}, 1200))), time.Minute, byteLimited.Revision())
		if err != nil || byteLimited.Stats().Bytes > 4096 {
			t.Fatal(err, byteLimited.Stats())
		}
	}
	if byteLimited.Stats().Evictions == 0 {
		t.Fatal("byte cap did not evict query indexes/results")
	}
}

func TestQueryMemoryObservedChangesDeletesAndFillFence(t *testing.T) {
	cache := requireQueryCache(t, Policy{}, nil)
	scope, first, second := [32]byte{1}, [32]byte{2}, [32]byte{3}
	_, _, err := cache.Put(first, scope, querySnapshot("CN=alice,DC=example,DC=test"), time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldRevision := cache.Revision()
	changed := querySnapshot("CN=bob,DC=example,DC=test")
	stored, revision, err := cache.Put(second, scope, changed, time.Minute, oldRevision)
	if err != nil || !stored || revision == oldRevision {
		t.Fatal("changed membership did not invalidate dependencies", stored, revision, err)
	}
	if _, found := cache.Get(first); found {
		t.Fatal("old membership survived observation")
	}
	if stored, _, putErr := cache.Put(first, scope, querySnapshot("CN=alice,DC=example,DC=test"), time.Minute, oldRevision); stored || putErr != nil {
		t.Fatal("obsolete flight resurrected invalidated membership or failed", putErr)
	}
	omitted := QuerySnapshot{Result: &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=group,DC=example,DC=test", nil)}}, Projection: []string{"member"}, Reusable: true}
	_, _, err = cache.Put(first, scope, omitted, time.Minute, cache.Revision())
	if err != nil {
		t.Fatal(err)
	}
	if _, found := cache.Get(second); found {
		t.Fatal("observed attribute deletion retained old values")
	}
	missing := QuerySnapshot{Result: &ldap.SearchResult{}, Code: 32, MissingDN: "CN=group,DC=example,DC=test"}
	_, revision, err = cache.Put(second, scope, missing, 0, cache.Revision())
	if err != nil || cache.Stats().Entries != 0 || revision == 0 {
		t.Fatal("uncached observed deletion retained dependencies", err, cache.Stats())
	}
}

func TestQueryMemoryTTLCloneAndTypesOnlyDoNotInventChanges(t *testing.T) {
	now := time.Now()
	cache := requireQueryCache(t, Policy{TTL: time.Second}, func() time.Time { return now })
	key, scope := [32]byte{1}, [32]byte{2}
	snapshot := querySnapshot("CN=alice,DC=example,DC=test")
	if stored, _, err := cache.Put(key, scope, snapshot, time.Minute, 0); err != nil || !stored {
		t.Fatal("initial snapshot not stored", err)
	}
	snapshot.Result.Entries[0].Attributes[0].Values[0] = "mutated"
	first, found := cache.Get(key)
	if !found || first.Result == nil {
		t.Fatal("first snapshot unavailable")
	}
	first.Result.Entries[0].Attributes[0].ByteValues[0][0] = 'X'
	second, found := cache.Get(key)
	if !found || second.Result == nil {
		t.Fatal("second snapshot unavailable")
	}
	if string(second.Result.Entries[0].GetRawAttributeValue("member")) != "CN=alice,DC=example,DC=test" {
		t.Fatal("snapshot alias escaped")
	}
	typesOnly := QuerySnapshot{Result: &ldap.SearchResult{Entries: []*ldap.Entry{{DN: second.Result.Entries[0].DN, Attributes: []*ldap.EntryAttribute{{Name: "member"}}}}}, Projection: []string{"member"}}
	if _, _, err := cache.Put([32]byte{3}, scope, typesOnly, time.Minute, cache.Revision()); err != nil {
		t.Fatal(err)
	}
	if _, found := cache.Get(key); !found {
		t.Fatal("typesOnly response inferred membership deletion")
	}
	now = now.Add(time.Second)
	if _, found := cache.Get(key); found || cache.Stats().Bytes != 0 {
		t.Fatal("configured TTL extended", cache.Stats())
	}
}

func TestQueryMemoryInvalidInputsFailExplicitly(t *testing.T) {
	if _, err := NewQueryCache(Policy{TTL: -time.Second}, nil); err == nil {
		t.Fatal("invalid policy accepted")
	}

	cache := requireQueryCache(t, Policy{}, nil)
	for _, snapshot := range []QuerySnapshot{{}, {Result: &ldap.SearchResult{Controls: []ldap.Control{ldap.NewControlPaging(1)}}}, {Result: &ldap.SearchResult{Entries: []*ldap.Entry{nil}}}} {
		if _, _, err := cache.Put([32]byte{}, [32]byte{}, snapshot, time.Minute, 0); err == nil {
			t.Fatal("invalid/incomplete snapshot accepted")
		}
	}
}

func TestQueryInvalidationUsesLDAPDNCaseAndMultiValueEquivalence(t *testing.T) {
	cache := requireQueryCache(t, Policy{}, nil)
	first := querySnapshot("CN=alice,DC=example,DC=test")
	first.Result.Entries[0].DN = "CN=Σ+OU=People,DC=example,DC=test"
	second := querySnapshot("CN=bob,DC=example,DC=test")
	second.Result.Entries[0].DN = "ou=people+cn=ς,dc=EXAMPLE,dc=TEST"
	firstDN, err := ldap.ParseDN(first.Result.Entries[0].DN)
	secondDN, otherErr := ldap.ParseDN(second.Result.Entries[0].DN)
	if err != nil || otherErr != nil || !firstDN.EqualFold(secondDN) {
		t.Fatal("fixture is not LDAP DN-equivalent")
	}
	scope := [32]byte{1}
	if stored, _, err := cache.Put([32]byte{2}, scope, first, time.Minute, cache.Revision()); err != nil || !stored {
		t.Fatal("first snapshot not stored", err)
	}
	if stored, _, err := cache.Put([32]byte{3}, scope, second, time.Minute, cache.Revision()); err != nil || !stored {
		t.Fatal("second snapshot not stored", err)
	}
	if _, found := cache.Get([32]byte{2}); found {
		t.Fatal("case-equivalent changed object retained stale membership")
	}
}

func TestZeroValueQueryCacheDoesNotPanic(t *testing.T) {
	var zero QueryCache
	if zero.Revision() != 0 {
		t.Fatal("zero cache revision non-zero")
	}
	if stats := zero.Stats(); stats != (QueryCacheStats{}) {
		t.Fatalf("zero cache stats = %+v", stats)
	}
	if _, ok := zero.Get([32]byte{1}); ok {
		t.Fatal("zero cache Get returned hit")
	}
	if _, ok := zero.Reuse([32]byte{1}, "CN=alice,DC=example,DC=test", []string{"cn"}, nil, func(*ldap.Entry) (bool, bool) { return true, true }, false, time.Minute); ok {
		t.Fatal("zero cache Reuse returned hit")
	}
	if _, _, err := zero.Put([32]byte{1}, [32]byte{1}, querySnapshot("CN=alice,DC=example,DC=test"), time.Minute, 0); err == nil {
		t.Fatal("zero cache Put succeeded")
	}
}
