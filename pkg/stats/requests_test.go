package stats

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestRequestSnapshotsHaveFiniteLabelsAndCorrectOutcomes(t *testing.T) {
	t.Parallel()
	var counters, other RequestCounters
	counters.ObserveRequest("nss", time.Millisecond, fmt.Errorf("wrapped: %w", context.DeadlineExceeded), true)
	counters.ObserveRequest("nss", time.Millisecond, context.Canceled, false)
	for index := range 1000 {
		counters.ObserveRequest(fmt.Sprintf("user-%d", index), time.Second, nil, false)
	}
	snapshot := counters.Snapshot()
	if len(snapshot) != 7 {
		t.Fatalf("got %d request labels, want 7", len(snapshot))
	}
	for i, service := range []string{"nss", "dns", "kerberos", "autofs", "ssh", "sudo", "infopipe"} {
		if got := snapshot[i].Service; got != service {
			t.Errorf("service label %d = %q, want %q", i, got, service)
		}
	}
	if got, want := snapshot[0], (RequestSnapshot{
		Service: "nss", Count: 2, Errors: 2, Timeouts: 1, Canceled: 1,
		TotalNS: uint64(2 * time.Millisecond), Latency: [6]uint64{2},
	}); got != want {
		t.Fatalf("request snapshot = %+v, want %+v", got, want)
	}
	if got := other.Snapshot()[0].Count; got != 0 {
		t.Errorf("an independent owner recorded %d requests", got)
	}

	snapshot[0].Count = 0
	if counters.Snapshot()[0].Count != 2 {
		t.Fatal("snapshot exposes mutable registry")
	}
}

func TestAutofsRequestMetricsAreNotSilentlyDropped(t *testing.T) {
	t.Parallel()
	var counters RequestCounters
	before := counters.Snapshot()[3]
	counters.ObserveRequest("autofs", 2*time.Millisecond, nil, false)
	counters.ObserveRequest("autofs", time.Second, context.DeadlineExceeded, true)
	counters.ObserveRequest("autofs", time.Millisecond, context.Canceled, true)
	after := counters.Snapshot()[3]
	if after.Service != "autofs" || after.Count != before.Count+3 || after.Errors != before.Errors+2 ||
		after.Timeouts != before.Timeouts+1 || after.Canceled != before.Canceled+1 ||
		after.TotalNS != before.TotalNS+uint64(time.Second+3*time.Millisecond) {
		t.Fatal("autofs request metrics lost", before, after)
	}
}
