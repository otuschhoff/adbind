package multidc_test

import (
	"testing"

	"github.com/otuschhoff/adbind/ad/multidc"
)

func TestCompareReplicaSets(t *testing.T) {
	t.Parallel()
	type item struct {
		id  string
		val string
	}
	key := func(x item) string { return x.id }
	eq := func(a, b item) bool { return a == b }

	ref := []item{{id: "1", val: "a"}, {id: "2", val: "b"}, {id: "3", val: "c"}}
	obs := []item{{id: "1", val: "a"}, {id: "2", val: "CHANGED"}, {id: "4", val: "d"}}

	diffs, truncated := multidc.CompareReplicaSets(nil, "dc1", ref, "dc2", obs, key, eq, 10)
	if truncated || len(diffs) != 3 {
		t.Fatalf("diffs = (%+v, truncated=%t), want 3", diffs, truncated)
	}
	if diffs[0].Key != "2" || diffs[0].Change != multidc.DiffChanged ||
		diffs[1].Key != "3" || diffs[1].Change != multidc.DiffMissing ||
		diffs[2].Key != "4" || diffs[2].Change != multidc.DiffExtra {
		t.Fatalf("unexpected diffs: %+v", diffs)
	}

	capped, trunc := multidc.CompareReplicaSets(nil, "dc1", ref, "dc2", obs, key, eq, 2)
	if !trunc || len(capped) != 2 {
		t.Fatalf("capped = (%+v, truncated=%t), want 2+truncated", capped, trunc)
	}
}
