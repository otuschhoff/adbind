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
)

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
	if initialWriteErr := store.SetJSON("hit", "old"); initialWriteErr != nil {
		t.Fatal(initialWriteErr)
	}
	writer, err := store.db.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { var value string; _, readErr := store.GetJSON("hit", &value); done <- readErr }()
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
		if setErr := tx.SetJSONWithExpiry("hit", "new", time.Time{}); setErr != nil {
			return setErr
		}
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	var value string
	if _, readErr := store.GetJSON("hit", &value); readErr != nil || value != "old" {
		t.Fatal("failed transaction published")
	}
	for index := 0; index < 20; index++ {
		if err := store.SetJSONBounded(fmt.Sprintf("cache:%02d", index), "cache:", index, time.Now().Add(time.Minute), 3, 1024); err != nil {
			t.Fatal(err)
		}
	}
	if count, countErr := store.CountPrefix("cache:"); countErr != nil || count != 3 {
		t.Fatalf("entries=%d, error=%v", count, countErr)
	}
	if err := store.SetJSONBounded("cache:large", "cache:", make([]byte, 2048), time.Now().Add(time.Minute), 3, 1024); err == nil {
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
					if err := transaction.SetJSONWithExpiry(fmt.Sprintf("user:%05d", index), payload, time.Time{}); err != nil {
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
				found, err := store.GetJSON(key, &record)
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
	if err := store.SetJSON("shared", uint64(1)); err != nil {
		b.Fatal(err)
	}
	var operations atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(worker *testing.PB) {
		for worker.Next() {
			index := operations.Add(1)
			if index%20 == 0 {
				if err := store.SetJSON("shared", index); err != nil {
					b.Error(err)
				}
			} else {
				var value uint64
				found, err := store.GetJSON("shared", &value)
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
				if err := transaction.SetJSONWithExpiry(key, iteration, time.Time{}); err != nil {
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
	for index := 0; index < 300; index++ {
		if pageWriteErr := store.SetJSON(fmt.Sprintf("page:%03d", index), index); pageWriteErr != nil {
			t.Fatal(pageWriteErr)
		}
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
	if err := store.IterateJSONPrefix("page:", func() any { return new(int) }, func(key string, _ any) error { count++; return store.SetJSON("callback", key) }); err != nil {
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
	if _, err := store.GetJSON("bad", &value); err == nil {
		t.Fatal("corruption trusted")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetJSON("after-close", 1); err == nil {
		t.Fatal("closed store write accepted")
	}
}
