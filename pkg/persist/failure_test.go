package persist

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

func openFailureTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close test store: %v", closeErr)
		}
	})
	return store
}

func TestIterationCorruptionCannotAppearComplete(t *testing.T) {
	store := openFailureTestStore(t)
	for index := 0; index < 130; index++ {
		if recordErr := store.SetCBOR(fmt.Sprintf("scan:%03d", index), index); recordErr != nil {
			t.Fatal(recordErr)
		}
	}
	if corruptErr := store.SetCBOR("scan:secret-private-key", "not an integer"); corruptErr != nil {
		t.Fatal(corruptErr)
	}
	count := 0
	err := store.IterateCBORPrefix("scan:", func() any { return new(int) }, func(string, any) error {
		count++
		return store.SetCBOR("outside-scan", count)
	})
	if err == nil {
		t.Fatalf("corrupt scan appeared complete after %d records", count)
	}
	if count != 130 {
		t.Fatalf("callbacks before corruption=%d, want 130", count)
	}
	var value int
	if _, err := store.GetCBOR("scan:secret-private-key", &value); err == nil || strings.Contains(err.Error(), "secret-private-key") {
		t.Fatalf("corruption must return an error without its key: %v", err)
	}
}

func TestWriteEncodingErrorsOmitCacheKey(t *testing.T) {
	store := openFailureTestStore(t)

	const key = "private-cache-key"
	value := make(chan int)
	for name, write := range map[string]func() error{
		"set":      func() error { return store.SetCBOR(key, value) },
		"expiring": func() error { return store.SetCBORWithExpiry(key, value, time.Now().Add(time.Hour)) },
		"transaction": func() error {
			return store.Update(func(tx *Transaction) error { return tx.SetCBORWithExpiry(key, value, time.Time{}) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := write()
			var cause *cbor.UnsupportedTypeError
			if !errors.As(err, &cause) || !strings.Contains(err.Error(), "encode") || strings.Contains(err.Error(), key) {
				t.Fatalf("unsafe or unclassifiable encoding error: %v", err)
			}
		})
	}
}

func TestCorruptCBORPreservesCauseAndExpiredDataRemainsAMiss(t *testing.T) {
	store := openFailureTestStore(t)
	if err := store.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(bucketKV))
		if err := bucket.Put([]byte("expired"), encodeValue(time.Now().Add(-time.Minute), []byte{0xff})); err != nil {
			return err
		}
		return bucket.Put([]byte("private-key"), encodeValue(time.Time{}, []byte{0xff}))
	}); err != nil {
		t.Fatal(err)
	}
	var value int
	if found, err := store.GetCBOR("expired", &value); found || err != nil {
		t.Fatal("expired corrupt payload ceased to be an ordinary miss", found, err)
	}
	if err := store.IterateCBORPrefix("expired", func() any { return new(int) }, func(string, any) error { t.Fatal("expired callback"); return nil }); err != nil {
		t.Fatal(err)
	}
	for name, operation := range map[string]func() error{
		"read": func() error { _, err := store.GetCBOR("private-key", &value); return err },
		"transaction-read": func() error {
			return store.Update(func(tx *Transaction) error { _, err := tx.GetCBOR("private-key", &value); return err })
		},
		"iterate": func() error {
			return store.IterateCBORPrefix("private", func() any { return new(int) }, func(string, any) error { t.Fatal("corrupt callback"); return nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := operation()
			var syntax *cbor.SyntaxError
			if !errors.Is(err, ErrCorrupt) || !errors.As(err, &syntax) || strings.Contains(err.Error(), "private-key") {
				t.Fatalf("unsafe or unclassifiable corruption error: %v", err)
			}
		})
	}
}

func TestClosedStoreOperationsReturnErrors(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for name, operation := range map[string]func() error{
		"read":   func() error { var value int; _, err := store.GetCBOR("key", &value); return err },
		"write":  func() error { return store.SetCBORWithExpiry("key", 1, time.Now().Add(time.Minute)) },
		"delete": func() error { return store.Delete("key") },
		"clear":  func() error { return store.DeletePrefix("key") },
		"iterate": func() error {
			return store.IterateCBORPrefix("key", func() any { return new(int) }, func(string, any) error { t.Fatal("closed-store callback"); return nil })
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
	store := openFailureTestStore(t)
	if err := store.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte(bucketKV)) }); err != nil {
		t.Fatal(err)
	}
	for name, action := range map[string]func() error{
		"read":   func() error { var value int; _, err := store.GetCBOR("key", &value); return err },
		"write":  func() error { return store.SetCBOR("key", 1) },
		"delete": func() error { return store.Delete("key") },
		"clear":  func() error { return store.DeletePrefix("key") },
		"count":  func() error { _, err := store.CountPrefix("key"); return err },
		"prune":  func() error { _, err := store.PruneExpired(1); return err },
		"iterate": func() error {
			return store.IterateCBORPrefix("key", func() any { return new(int) }, func(string, any) error { t.Fatal("missing bucket callback"); return nil })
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
