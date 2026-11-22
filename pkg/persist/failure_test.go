package persist

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

func TestIterationCorruptionCannotAppearComplete(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for index := 0; index < 130; index++ {
		if recordErr := store.SetJSON(fmt.Sprintf("scan:%03d", index), index); recordErr != nil {
			t.Fatal(recordErr)
		}
	}
	if corruptErr := store.SetJSON("scan:secret-private-key", "not an integer"); corruptErr != nil {
		t.Fatal(corruptErr)
	}
	count := 0
	err = store.IterateJSONPrefix("scan:", func() any { return new(int) }, func(string, any) error {
		count++
		return store.SetJSON("outside-scan", count)
	})
	if err == nil {
		t.Fatalf("corrupt scan appeared complete after %d records", count)
	}
	if count != 130 {
		t.Fatalf("callbacks before corruption=%d, want 130", count)
	}
	var value int
	if _, err := store.GetJSON("scan:secret-private-key", &value); err == nil || strings.Contains(err.Error(), "secret-private-key") {
		t.Fatalf("corruption must return an error without its key: %v", err)
	}
}

func TestWriteEncodingErrorsOmitCacheKey(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	const key = "private-cache-key"
	value := make(chan int)
	for name, write := range map[string]func() error{
		"set":      func() error { return store.SetJSON(key, value) },
		"expiring": func() error { return store.SetJSONWithExpiry(key, value, time.Now().Add(time.Hour)) },
		"transaction": func() error {
			return store.Update(func(tx *Transaction) error { return tx.SetJSONWithExpiry(key, value, time.Time{}) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := write()
			var cause *json.UnsupportedTypeError
			if !errors.As(err, &cause) || !strings.Contains(err.Error(), "encode") || strings.Contains(err.Error(), key) {
				t.Fatalf("unsafe or unclassifiable encoding error: %v", err)
			}
		})
	}
}

func TestCorruptJSONPreservesCauseAndExpiredDataRemainsAMiss(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(bucketKV)
		if err := bucket.Put([]byte("expired"), encodeValue(time.Now().Add(-time.Minute), []byte("{"))); err != nil {
			return err
		}
		return bucket.Put([]byte("private-key"), encodeValue(time.Time{}, []byte("{")))
	}); err != nil {
		t.Fatal(err)
	}
	var value int
	if found, err := store.GetJSON("expired", &value); found || err != nil {
		t.Fatal("expired corrupt payload ceased to be an ordinary miss", found, err)
	}
	if err := store.IterateJSONPrefix("expired", func() any { return new(int) }, func(string, any) error { t.Fatal("expired callback"); return nil }); err != nil {
		t.Fatal(err)
	}
	for name, operation := range map[string]func() error{
		"read": func() error { _, err := store.GetJSON("private-key", &value); return err },
		"transaction-read": func() error {
			return store.Update(func(tx *Transaction) error { _, err := tx.GetJSON("private-key", &value); return err })
		},
		"iterate": func() error {
			return store.IterateJSONPrefix("private", func() any { return new(int) }, func(string, any) error { t.Fatal("corrupt callback"); return nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := operation()
			var syntax *json.SyntaxError
			if !errors.Is(err, ErrCorrupt) || !errors.As(err, &syntax) || strings.Contains(err.Error(), "private-key") {
				t.Fatalf("unsafe or unclassifiable corruption error: %v", err)
			}
		})
	}
}

func TestClosedStoreOperationsReturnErrors(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for name, operation := range map[string]func() error{
		"read":   func() error { var value int; _, err := store.GetJSON("key", &value); return err },
		"write":  func() error { return store.SetJSONWithExpiry("key", 1, time.Now().Add(time.Minute)) },
		"delete": func() error { return store.Delete("key") },
		"clear":  func() error { return store.DeletePrefix("key") },
		"iterate": func() error {
			return store.IterateJSONPrefix("key", func() any { return new(int) }, func(string, any) error { t.Fatal("closed-store callback"); return nil })
		},
		"count": func() error { _, err := store.CountPrefix("key"); return err },
		"prune": func() error { _, err := store.PruneExpired(1); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := operation(); !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
				t.Fatalf("closed store returned %v", err)
			}
		})
	}
}

func TestMissingBucketNeverAppearsSuccessful(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(bucketKV) }); err != nil {
		t.Fatal(err)
	}
	for name, action := range map[string]func() error{
		"read":   func() error { var value int; _, err := store.GetJSON("key", &value); return err },
		"write":  func() error { return store.SetJSON("key", 1) },
		"delete": func() error { return store.Delete("key") },
		"clear":  func() error { return store.DeletePrefix("key") },
		"count":  func() error { _, err := store.CountPrefix("key"); return err },
		"prune":  func() error { _, err := store.PruneExpired(1); return err },
		"iterate": func() error {
			return store.IterateJSONPrefix("key", func() any { return new(int) }, func(string, any) error { t.Fatal("missing bucket callback"); return nil })
		},
		"transaction": func() error {
			return store.Update(func(*Transaction) error { t.Fatal("missing bucket transaction callback"); return nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := action(); !errors.Is(err, ErrUnavailable) {
				t.Fatal("missing bucket looked available", err)
			}
		})
	}
}
