package stats

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestRequestSnapshotsHaveFiniteLabelsAndCorrectOutcomes(t *testing.T) {
	before := Requests()
	ObserveRequest("nss", time.Millisecond, context.DeadlineExceeded, true)
	ObserveRequest("nss", time.Millisecond, context.Canceled, false)
	for index := 0; index < 1000; index++ {
		ObserveRequest(fmt.Sprintf("user-%d", index), time.Second, nil, false)
	}
	after := Requests()
	if len(after) != 3 || after[0].Count != before[0].Count+2 || after[0].Errors != before[0].Errors+2 || after[0].Timeouts != before[0].Timeouts+1 || after[0].Canceled != before[0].Canceled+1 {
		t.Fatalf("request snapshots: %+v", after)
	}
	after[0].Service = "mutated"
	if Requests()[0].Service != "nss" {
		t.Fatal("snapshot exposes mutable registry")
	}
}
