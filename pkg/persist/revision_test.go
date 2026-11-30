package persist

import (
	"errors"
	"testing"
	"time"
)

func TestRevisionFencesEveryMutationAndClose(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Update(func(tx *Transaction) error {
		return tx.SetJSONWithExpiry("expired", "value", time.Now().Add(-time.Hour))
	}); err != nil {
		t.Fatal(err)
	}
	rollback := errors.New("rollback")
	writes := []func() error{
		func() error { return store.SetJSON("key", "value") },
		func() error { return store.SetJSONWithExpiry("key", "value", time.Now().Add(time.Hour)) },
		func() error { return store.Delete("key") },
		func() error { return store.DeletePrefix("key") },
		func() error { return store.Update(func(*Transaction) error { return nil }) },
		func() error { _, err := store.PruneExpired(1); return err },
		func() error { return store.SetJSONBounded("key", "key", "value", time.Now().Add(time.Hour), 1, 4096) },
		func() error {
			err := store.Update(func(*Transaction) error { return rollback })
			if !errors.Is(err, rollback) {
				t.Fatalf("rollback cause: %v", err)
			}
			return nil
		},
		store.Close,
	}
	for i, write := range writes {
		before := store.Revision()
		if err := write(); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		if got := store.Revision(); got <= before || got%2 != 0 {
			t.Fatalf("write %d revision=%d before=%d", i, got, before)
		}
	}
}

func TestRevisionMarksUncommittedWrite(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = store.Close() })
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- store.Update(func(*Transaction) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	revision := store.Revision()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if revision%2 == 0 || store.Revision() != revision+1 {
		t.Fatalf("write not fenced: during=%d after=%d", revision, store.Revision())
	}
}

func TestPruneWithoutExpiredRecordsKeepsRevision(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = store.Close() })
	if err := store.SetJSON("alive", "value"); err != nil {
		t.Fatal(err)
	}
	before := store.Revision()
	if removed, err := store.PruneExpired(128); err != nil || removed != 0 || store.Revision() != before {
		t.Fatalf("no-op pruning invalidated readers: removed=%d error=%v before=%d after=%d", removed, err, before, store.Revision())
	}
	if err := store.Update(func(tx *Transaction) error {
		return tx.SetJSONWithExpiry("expired", "value", time.Now().Add(-time.Hour))
	}); err != nil {
		t.Fatal(err)
	}
	before = store.Revision()
	if removed, err := store.PruneExpired(128); err != nil || removed != 1 || store.Revision() != before+2 {
		t.Fatalf("deleting prune was not fenced: removed=%d error=%v before=%d after=%d", removed, err, before, store.Revision())
	}
}

func TestPruneResumesAfterLastExaminedKey(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	expired := time.Unix(1, 0)
	if err := store.Update(func(tx *Transaction) error {
		if err := tx.SetJSONWithExpiry("a", "expired", expired); err != nil {
			return err
		}
		if err := tx.SetJSONWithExpiry("b", "live", time.Time{}); err != nil {
			return err
		}
		return tx.SetJSONWithExpiry("c", "expired", expired)
	}); err != nil {
		t.Fatal(err)
	}
	for step, want := range []int{1, 0, 1, 0} {
		if got, err := store.PruneExpired(1); err != nil || got != want {
			t.Fatalf("batch %d removed %d, err=%v; want %d", step+1, got, err, want)
		}
	}
}
