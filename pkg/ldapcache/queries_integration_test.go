package ldapcache

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestQueryRecordExactAccountingThreshold(t *testing.T) {
	snapshot := querySnapshot("")
	overhead, err := snapshotBytes(snapshot)
	if err != nil || overhead >= 1024 {
		t.Fatal("invalid accounting fixture", overhead, err)
	}
	for _, extra := range []int{0, 1} {
		cache, err := NewQueryCache(Policy{MaxRecordBytes: 1024}, nil)
		if err != nil {
			t.Fatal(err)
		}
		snapshot := querySnapshot(strings.Repeat("x", 1024-overhead+extra))
		inserted, _, err := cache.Put([32]byte{1}, [32]byte{2}, snapshot, time.Minute, 0)
		if err != nil || inserted != (extra == 0) {
			t.Fatal("per-record boundary not enforced", extra, inserted, err)
		}
		stats := cache.Stats()
		if extra == 0 && (stats.Bytes != 1024 || stats.Entries != 2) {
			t.Fatal("result and index accounting mismatch", stats)
		}
		if extra == 1 && (stats.Bytes != 0 || stats.Entries != 0 || stats.Rejected != 1) {
			t.Fatal("oversize record retained", stats)
		}
	}
}

func TestLegacyDirectoryObserversFenceQueryScopes(t *testing.T) {
	stores := new(persist.Owner)
	_, err := stores.Open(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	state := NewState(nil, stores)
	other := NewState(nil, stores)
	writer := Writer{State: state}
	snapshot := querySnapshot("CN=alice,DC=example,DC=test")
	for _, observe := range []struct {
		name string
		run  func() error
	}{
		{"save", func() error {
			return writer.SaveProjectedEntries("dc1", snapshot.Result.Entries, snapshot.Projection)
		}},
		{"delete", func() error { return writer.DeleteRecord(snapshot.Result.Entries[0].DN) }},
		{"flush", writer.FlushAll},
		{"policy", func() error { return state.ConfigurePolicy(DefaultPolicy()) }},
	} {
		t.Run(observe.name, func(t *testing.T) {
			before := state.QueryRevision()
			if err := observe.run(); err != nil {
				t.Fatal(err)
			}
			if state.QueryRevision() <= before || other.QueryRevision() != 0 {
				t.Fatal("directory observation left old query scope reachable")
			}
		})
	}
	if err := stores.Close(); err != nil {
		t.Fatal(err)
	}
	before := state.QueryRevision()
	if err := writer.FlushAll(); err != nil || state.QueryRevision() <= before || other.QueryRevision() != 0 {
		t.Fatal("memory-only flush did not fence queries", err)
	}
}
