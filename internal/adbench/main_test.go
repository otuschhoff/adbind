package adbench

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestHistogramQuantiles(t *testing.T) {
	var hist histogram
	for index := 0; index < 100; index++ {
		hist.observe(time.Microsecond)
	}
	if hist.percentile(50) != 1024 || hist.percentile(99) != 1024 {
		t.Fatal("incorrect bounded quantile")
	}
}

func TestRunRejectsUnboundedInputs(t *testing.T) {
	cases := []struct {
		name   string
		config settings
	}{
		{name: "too many workers", config: settings{Duration: time.Second, Workers: 65, Entries: 10}},
		{name: "too many entries", config: settings{Duration: time.Second, Workers: 1, Entries: 100001}},
		{name: "warmup consumes duration", config: settings{Duration: time.Second, Workers: 1, Entries: 10, Warmup: time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			if err := run(t.Context(), nil, tc.config, json.NewEncoder(&output)); err == nil {
				t.Fatal("unbounded config accepted")
			}
			if output.Len() != 0 {
				t.Fatalf("invalid config emitted benchmark records: %s", output.Bytes())
			}
		})
	}
}

func TestBenchmarkFixtureOperations(t *testing.T) {
	store, err := persist.Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	const entries = 501 // Includes one record in the second write batch.
	keys, err := seedBenchmarkStore(store, entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != entries {
		t.Fatalf("seeded %d keys, want %d", len(keys), entries)
	}
	count, err := store.CountPrefix("fixture:")
	if err != nil || count != entries {
		t.Fatalf("stored fixture count = %d, error = %v; want %d", count, err, entries)
	}
	key := keys[entries-1]
	if benchmarkRequestOK(store, "fixture:missing", 2) {
		t.Fatal("benchmark accepted a miss for an expected hit")
	}
	for _, tc := range []struct {
		name  string
		index uint64
		value uint64
	}{
		{name: "expected miss", index: 1, value: 1},
		{name: "expected hit", index: 2, value: 1},
		{name: "overwrite", index: 20, value: 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !benchmarkRequestOK(store, key, tc.index) {
				t.Fatal("benchmark rejected expected operation outcome")
			}
			var value uint64
			found, err := store.GetCBOR(key, &value)
			if err != nil || !found || value != tc.value {
				t.Fatalf("fixture lookup = (%t, %d, %v); want (true, %d, nil)", found, value, err, tc.value)
			}
		})
	}
}
