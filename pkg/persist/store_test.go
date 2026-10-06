package persist

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestReadOnlyHitsAndAtomicBoundedWrites(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SetJSON("hit", "old"); err != nil {
		t.Fatal(err)
	}
	writer, err := store.db.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { var value string; _, err := store.GetJSON("hit", &value); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		writer.Rollback()
		t.Fatal("hit requires writer lock")
	}
	writer.Rollback()
	failure := errors.New("injected write failure")
	err = store.Update(func(tx *Transaction) error {
		if err := tx.SetJSONWithExpiry("hit", "new", time.Time{}); err != nil {
			return err
		}
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	var value string
	if _, err := store.GetJSON("hit", &value); err != nil || value != "old" {
		t.Fatal("failed transaction published")
	}
	for index := 0; index < 20; index++ {
		if err := store.SetJSONBounded(fmt.Sprintf("cache:%02d", index), "cache:", index, time.Now().Add(time.Minute), 3, 1024); err != nil {
			t.Fatal(err)
		}
	}
	if count, _ := store.CountPrefix("cache:"); count != 3 {
		t.Fatalf("entries=%d", count)
	}
	if err := store.SetJSONBounded("cache:large", "cache:", make([]byte, 2048), time.Now().Add(time.Minute), 3, 1024); err == nil {
		t.Fatal("oversized record admitted")
	}
	if count, _ := store.CountPrefix("cache:"); count != 3 {
		t.Fatal("failed admission damaged cache")
	}
}

func TestPagedIterationRestartAndCorruption(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 300; index++ {
		if err := store.SetJSON(fmt.Sprintf("page:%03d", index), index); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	count := 0
	if err := store.IterateJSONPrefix("page:", func() any { return new(int) }, func(key string, value any) error { count++; return store.SetJSON("callback", key) }); err != nil {
		t.Fatal(err)
	}
	if count != 300 {
		t.Fatalf("count=%d", count)
	}
	if err := store.Update(func(tx *Transaction) error {
		return tx.tx.Bucket(bucketKV).Put([]byte("bad"), encodeValue(time.Time{}, []byte("{broken")))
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
