package ldapcache

import (
	"math"
	"testing"
	"time"
)

func TestPolicyDefaultsAndBoundaries(t *testing.T) {
	defaults := Policy{TTL: 300 * time.Second, MaxEntries: 10000, MaxBytes: 64 << 20, MaxRecordBytes: 1 << 20}
	if got := DefaultPolicy(); got != defaults {
		t.Fatalf("named defaults changed: %+v", got)
	}
	policyCopy := DefaultPolicy()
	policyCopy.MaxEntries = 1
	if policyCopy.MaxEntries != 1 || DefaultPolicy() != defaults {
		t.Fatal("caller mutated shared defaults")
	}
	if got, err := NormalizePolicy(Policy{}); err != nil || got != defaults {
		t.Fatalf("zero policy changed: %+v %v", got, err)
	}

	minimum := Policy{TTL: time.Second, MaxEntries: 1, MaxBytes: 4096, MaxRecordBytes: 1024}
	large := Policy{TTL: time.Duration(math.MaxInt64), MaxEntries: math.MaxInt, MaxBytes: math.MaxInt, MaxRecordBytes: math.MaxInt}
	for _, policy := range []Policy{defaults, minimum, large} {
		if got, err := NormalizePolicy(policy); err != nil || got != policy {
			t.Fatalf("valid policy was rejected or changed: %+v -> %+v %v", policy, got, err)
		}
	}
	for _, policy := range []Policy{
		{TTL: -1},
		{TTL: time.Second - 1},
		{MaxEntries: -1},
		{MaxBytes: -1},
		{MaxBytes: 4095},
		{MaxRecordBytes: -1},
		{MaxRecordBytes: 1023},
		{MaxBytes: 4096, MaxRecordBytes: 4097},
		{MaxBytes: 4096}, // A defaulted record cap must still fit the explicit pool.
	} {
		if _, err := NormalizePolicy(policy); err == nil {
			t.Fatalf("invalid policy accepted: %+v", policy)
		}
	}
	for _, policy := range []Policy{
		{TTL: 7 * time.Second}, {MaxEntries: 3}, {MaxBytes: 2 << 20}, {MaxRecordBytes: 2048},
	} {
		got, err := NormalizePolicy(policy)
		if err != nil {
			t.Fatal(err)
		}
		again, err := NormalizePolicy(got)
		if err != nil || again != got {
			t.Fatalf("normalization is not idempotent: %+v %+v %v", got, again, err)
		}
		if policy.TTL != 0 && got.TTL != policy.TTL ||
			policy.MaxEntries != 0 && got.MaxEntries != policy.MaxEntries ||
			policy.MaxBytes != 0 && got.MaxBytes != policy.MaxBytes ||
			policy.MaxRecordBytes != 0 && got.MaxRecordBytes != policy.MaxRecordBytes {
			t.Fatalf("normalization overwrote explicit policy: %+v -> %+v", policy, got)
		}
	}
}

func TestPolicyPublicationAndQueryCacheShareNormalization(t *testing.T) {
	t.Parallel()
	state := new(State)
	other := new(State)
	if state.CurrentPolicy() != DefaultPolicy() {
		t.Fatal("unconfigured current policy differs from defaults")
	}
	for _, requested := range []Policy{{}, {TTL: 7 * time.Second, MaxEntries: 3, MaxBytes: 4096, MaxRecordBytes: 1024}} {
		want, err := NormalizePolicy(requested)
		if err != nil {
			t.Fatal(err)
		}
		revision := state.QueryRevision()
		if configureErr := state.ConfigurePolicy(requested); configureErr != nil || state.CurrentPolicy() != want || state.QueryRevision() != revision+1 {
			t.Fatalf("published policy/fence differs: %+v %v", state.CurrentPolicy(), configureErr)
		}
		cache, err := NewQueryCache(requested, nil)
		if err != nil || cache.policy != want {
			t.Fatalf("query cache policy differs: %+v %v", cache, err)
		}
		revision = state.QueryRevision()
		if err := state.ConfigurePolicy(Policy{TTL: -1}); err == nil || state.CurrentPolicy() != want || state.QueryRevision() != revision {
			t.Fatal("invalid policy changed published policy or fenced callers", err)
		}
		if other.CurrentPolicy() != DefaultPolicy() || other.QueryRevision() != 0 {
			t.Fatal("policy publication crossed runtime owners")
		}
		if cache, err := NewQueryCache(Policy{TTL: -1}, nil); cache != nil || err == nil {
			t.Fatalf("invalid query policy produced a cache: %+v %v", cache, err)
		}
	}
}
