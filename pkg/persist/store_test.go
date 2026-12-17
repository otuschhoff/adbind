package persist

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestOpenIsolatesLegacyCache(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const filename = "adbind.db"
	path := filepath.Join(dir, filename)
	root, rootErr := os.OpenRoot(dir)
	if rootErr != nil {
		t.Fatal(rootErr)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	db, openErr := bolt.Open(path, 0o600, nil)
	if openErr != nil {
		t.Fatal(openErr)
	}
	writeErr := db.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucket([]byte("kv"))
		if err != nil {
			return err
		}
		return bucket.Put([]byte("old"), encodeValue(time.Time{}, []byte(`"cached"`)))
	})
	if err := errors.Join(writeErr, db.Close()); err != nil {
		t.Fatal(err)
	}
	before, readErr := root.ReadFile(filename)
	if readErr != nil {
		t.Fatal(readErr)
	}
	store, storeErr := Open(nil, dir)
	if storeErr != nil {
		t.Fatal(storeErr)
	}
	t.Cleanup(func() { closeTestStore(t, store) })
	var value string
	if found, err := store.GetCBOR("old", &value); err != nil || found {
		t.Fatalf("new store used the old cache: found=%t err=%v", found, err)
	}
	if old, err := Open(nil, path); !errors.Is(err, ErrIncompatibleFormat) {
		if old != nil {
			closeTestStore(t, old)
		}
		t.Fatalf("explicit old cache: got %v, want incompatible format", err)
	}
	after, err := root.ReadFile(filename)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("legacy cache was modified: %v", err)
	}
}

func TestCBORPayloadLimitAndReopen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, storeErr := Open(nil, dir)
	if storeErr != nil {
		t.Fatal(storeErr)
	}
	t.Cleanup(func() { closeTestStore(t, store) })

	type record struct {
		Values map[string][]string
		Expiry time.Time
		Packet []byte
	}
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Hour + 123456789*time.Nanosecond)
	const raw = "\x00\xff\xfe"
	want := record{
		Values: map[string][]string{"name": {raw, "Équipe"}},
		Expiry: expires,
		Packet: []byte(raw),
	}
	payload, encodeErr := cacheEncoder.Marshal(want)
	if encodeErr != nil {
		t.Fatal(encodeErr)
	}
	if err := store.Update(func(tx *Transaction) error {
		if writeErr := tx.SetCBORWithExpiry("rollback", true, expires); writeErr != nil {
			return writeErr
		}
		return tx.SetCBORWithPayloadLimit("record", want, expires, len(payload)-1)
	}); err == nil {
		t.Fatal("accepted a payload one byte above the configured limit")
	}
	var rolledBack bool
	if found, err := store.GetCBOR("rollback", &rolledBack); err != nil || found {
		t.Fatalf("failed transaction did not roll back: found=%t err=%v", found, err)
	}
	if err := store.Update(func(tx *Transaction) error {
		return tx.SetCBORWithPayloadLimit("record", want, expires, len(payload))
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(nil, filepath.Join(dir, CacheFilename))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestStore(t, reopened) })
	var got record
	found, err := reopened.GetCBOR("record", &got)
	if err != nil || !found {
		t.Fatalf("reopened read: found=%t err=%v", found, err)
	}
	if !got.Expiry.Equal(expires) || !bytes.Equal(got.Packet, want.Packet) {
		t.Fatalf("timestamp or packet changed: %#v", got)
	}
	values := got.Values["name"]
	if len(values) != 2 || values[0] != raw || values[1] != "Équipe" {
		t.Fatalf("string values changed: %q", values)
	}
}

func TestOpenRestrictsNewCacheDirectories(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not meaningful on Windows")
	}
	parent := filepath.Join(t.TempDir(), "cache")
	store, err := Open(nil, filepath.Join(parent, "records.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestStore(t, store) })
	info, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode&^0o750 != 0 {
		t.Fatalf("new cache directory permissions are too broad: %o", mode)
	}
}

func TestExpiryEncoding(t *testing.T) {
	t.Parallel()
	payload := []byte(`"cached"`)
	for _, tc := range []struct {
		name   string
		expiry time.Time
	}{
		{name: "no expiry"},
		{name: "earliest signed nanosecond", expiry: time.Unix(0, math.MinInt64)},
		{name: "before epoch", expiry: time.Unix(0, -1)},
		{name: "after epoch", expiry: time.Unix(0, 1)},
		{name: "latest signed nanosecond", expiry: time.Unix(0, math.MaxInt64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, body := decodeValue(encodeValue(tc.expiry, payload))
			if !got.Equal(tc.expiry) || !bytes.Equal(body, payload) {
				t.Fatalf("decoded (%s, %q), want (%s, %q)", got, body, tc.expiry, payload)
			}
		})
	}
}

func closeTestStore(t testing.TB, store *Store) {
	t.Helper()
	if err := store.Close(); err != nil {
		t.Errorf("close store: %v", err)
	}
}

func TestReadOnlyHitsAndAtomicBoundedWrites(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestStore(t, store)
	if initialWriteErr := store.SetCBOR("hit", "old"); initialWriteErr != nil {
		t.Fatal(initialWriteErr)
	}
	writer, err := store.db.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { var value string; _, readErr := store.GetCBOR("hit", &value); done <- readErr }()
	select {
	case readErr := <-done:
		if readErr != nil {
			t.Fatal(readErr)
		}
	case <-time.After(time.Second):
		if rollbackErr := writer.Rollback(); rollbackErr != nil {
			t.Error(rollbackErr)
		}
		t.Fatal("hit requires writer lock")
	}
	if rollbackErr := writer.Rollback(); rollbackErr != nil {
		t.Fatal(rollbackErr)
	}
	failure := errors.New("injected write failure")
	err = store.Update(func(tx *Transaction) error {
		if setErr := tx.SetCBORWithExpiry("hit", "new", time.Time{}); setErr != nil {
			return setErr
		}
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	var value string
	if _, readErr := store.GetCBOR("hit", &value); readErr != nil || value != "old" {
		t.Fatal("failed transaction published")
	}
	for index := 0; index < 20; index++ {
		if err := store.SetCBORBounded(fmt.Sprintf("cache:%02d", index), "cache:", index, time.Now().Add(time.Minute), 3, 1024); err != nil {
			t.Fatal(err)
		}
	}
	if count, countErr := store.CountPrefix("cache:"); countErr != nil || count != 3 {
		t.Fatalf("entries=%d, error=%v", count, countErr)
	}
	if err := store.SetCBORBounded("cache:large", "cache:", make([]byte, 2048), time.Now().Add(time.Minute), 3, 1024); err == nil {
		t.Fatal("oversized record admitted")
	}
	if count, countErr := store.CountPrefix("cache:"); countErr != nil || count != 3 {
		t.Fatalf("failed admission damaged cache: entries=%d, error=%v", count, countErr)
	}
}

func BenchmarkStoreLookup(b *testing.B) {
	for _, mode := range []string{"warm", "missing", "cold_decode"} {
		b.Run(mode, func(b *testing.B) {
			store, err := Open(nil, b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			defer closeTestStore(b, store)
			payload := map[string]any{"username": "fixture", "uid": 40123, "groups": []int{40124, 40125}}
			if err := store.Update(func(transaction *Transaction) error {
				for index := 0; index < 10000; index++ {
					if err := transaction.SetCBORWithExpiry(fmt.Sprintf("user:%05d", index), payload, time.Time{}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				key := "user:00000"
				if mode == "missing" {
					key = "missing"
				}
				if mode == "cold_decode" {
					key = fmt.Sprintf("user:%05d", index%10000)
				}
				var record map[string]any
				found, err := store.GetCBOR(key, &record)
				if err != nil || found != (mode != "missing") {
					b.Fatalf("lookup=%t %v", found, err)
				}
			}
		})
	}
}

func BenchmarkStoreConcurrent(b *testing.B) {
	store, err := Open(nil, b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer closeTestStore(b, store)
	if err := store.SetCBOR("shared", uint64(1)); err != nil {
		b.Fatal(err)
	}
	var operations atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(worker *testing.PB) {
		for worker.Next() {
			index := operations.Add(1)
			if index%20 == 0 {
				if err := store.SetCBOR("shared", index); err != nil {
					b.Error(err)
				}
			} else {
				var value uint64
				found, err := store.GetCBOR("shared", &value)
				if err != nil || !found {
					b.Errorf("read=%t %v", found, err)
				}
			}
		}
	})
}

func BenchmarkStorePagedWrite(b *testing.B) {
	store, err := Open(nil, b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer closeTestStore(b, store)
	keys := make([]string, 500)
	for index := range keys {
		keys[index] = fmt.Sprintf("refresh:%03d", index)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		if err := store.Update(func(transaction *Transaction) error {
			for _, key := range keys {
				if err := transaction.SetCBORWithExpiry(key, iteration, time.Time{}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestPagedIterationRestartAndCorruption(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	if setupErr := store.Update(func(tx *Transaction) error {
		for index := 0; index < 300; index++ {
			if pageWriteErr := tx.SetCBORWithExpiry(fmt.Sprintf("page:%03d", index), index, time.Time{}); pageWriteErr != nil {
				return pageWriteErr
			}
		}
		return nil
	}); setupErr != nil {
		t.Fatal(setupErr)
	}
	if closeErr := store.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	store, err = Open(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestStore(t, store)
	count := 0
	if err := store.IterateCBORPrefix("page:", func() any { return new(int) }, func(key string, _ any) error {
		count++
		if count%cacheScanPageSize == 1 || count == 300 {
			return store.SetCBOR("callback", key)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != 300 {
		t.Fatalf("count=%d", count)
	}
	if err := store.Update(func(tx *Transaction) error {
		return tx.tx.Bucket([]byte(bucketKV)).Put([]byte("bad"), encodeValue(time.Time{}, []byte("{broken")))
	}); err != nil {
		t.Fatal(err)
	}
	var value int
	if _, err := store.GetCBOR("bad", &value); err == nil {
		t.Fatal("corruption trusted")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetCBOR("after-close", 1); err == nil {
		t.Fatal("closed store write accepted")
	}
}
