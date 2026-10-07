package logging

import (
	"strings"
	"testing"
)

func TestEventLogIDsSeverityAndNativeSize(t *testing.T) {
	for severity := SevEmerg; severity <= SevDebug; severity++ {
		kind, err := eventLogType(severity)
		expected := uint16(4)
		if severity <= SevError {
			expected = 1
		} else if severity == SevWarn {
			expected = 2
		}
		if err != nil || kind != expected {
			t.Fatal("Event Log severity mapping", severity, kind, err)
		}
	}
	for id := EventLegacy; id <= EventSink; id++ {
		record, err := eventLogRecord(Record{Event: Event{ID: id, Severity: SevDebug, Message: strings.Repeat("a", 100000)}})
		if err != nil || len(record.Line) > EventLogMessageLimit || !record.Event.Truncated || record.Event.ID != id ||
			record.Event.OriginalBytes != 100000 {
			t.Fatal("Event Log size/truncation", len(record.Line), err)
		}
	}
	if _, err := eventLogRecord(Record{Event: Event{ID: 1004}}); err == nil {
		t.Fatal("unregistered message ID accepted")
	}
	for _, name := range []string{"Application", "adbind\\escape", "adbind\r\nsource", strings.Repeat("a", 129)} {
		if _, err := eventSource(name); err == nil {
			t.Fatal("unsafe source name accepted", name)
		}
	}
}
