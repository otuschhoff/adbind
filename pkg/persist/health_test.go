package persist

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func TestFailureDiagnosticsBoundedPrivateAndRateLimited(t *testing.T) {
	var tracker HealthTracker
	now := time.Now()
	privateError := fmt.Errorf("CN=private,DC=private secret-value: %w", ErrCorrupt)
	for index := 0; index < 1000; index++ {
		event, emit := tracker.record(DNSSRV, Write, privateError, now)
		if emit != (index == 0) {
			t.Fatalf("warning %d emitted=%t", index, emit)
		}
		record, err := logging.EncodeEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(record.Line, "private") || strings.Contains(record.Line, "secret-value") {
			t.Fatal("diagnostic leaked input", record.Line)
		}
		if event.ErrorCode != "corrupt" || event.Severity != logging.SevWarn {
			t.Fatalf("classification: %+v", event)
		}
	}
	if _, emit := tracker.record(DNSSRV, Write, bolterrors.ErrDatabaseNotOpen, now.Add(warningInterval-time.Nanosecond)); emit {
		t.Fatal("category change bypassed warning limit")
	}
	if _, emit := tracker.record(DNSSRV, Write, ErrUnavailable, now.Add(warningInterval)); !emit {
		t.Fatal("warning did not resume at the documented threshold")
	}
	if _, emit := tracker.record(Area(255), Operation(255), errors.New("arbitrary label"), now); !emit {
		t.Fatal("invalid enum did not enter fixed unknown bucket")
	}
	if _, emit := tracker.record(DNSSRV, Write, nil, now); emit {
		t.Fatal("success emitted a failure")
	}
	snapshot := tracker.snapshot()
	if len(snapshot) != 4 || snapshot[0].Area != "unknown" || snapshot[1].Failures != 1 || snapshot[2].Failures != 1000 || snapshot[3].Failures != 1 {
		t.Fatalf("unexpected finite counters: %+v", snapshot)
	}
}

func TestFailureDiagnosticsConcurrentCounts(t *testing.T) {
	var tracker HealthTracker
	var workers sync.WaitGroup
	for index := 0; index < 32; index++ {
		workers.Go(func() {
			for count := 0; count < 100; count++ {
				tracker.record(LDAPObject, Iterate, ErrCorrupt, time.Now())
				tracker.snapshot()
			}
		})
	}
	workers.Wait()
	rows := tracker.snapshot()
	if len(rows) != 1 || rows[0].Failures != 3200 {
		t.Fatalf("lost concurrent failures: %+v", rows)
	}
}

func TestDiagnosticNameOutOfRangeDoesNotPanic(t *testing.T) {
	if got := Area(255).diagnosticName(); got != "unknown" {
		t.Fatalf("Area(255).diagnosticName() = %q, want unknown", got)
	}
	if got := Operation(255).diagnosticName(); got != "unknown" {
		t.Fatalf("Operation(255).diagnosticName() = %q, want unknown", got)
	}
	if got := failureCategory(255).diagnosticName(); got != "other" {
		t.Fatalf("failureCategory(255).diagnosticName() = %q, want other", got)
	}
}
