package logging

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestEventSerializedLimitAndSchema(t *testing.T) {
	for _, text := range []string{strings.Repeat("a", 200000), strings.Repeat("\x00", 200000), strings.Repeat("\u96ea", 80000), strings.Repeat("\xff", 200000)} {
		record, err := EncodeEvent(Event{
			ID: EventListener, Severity: SevWarn, Timestamp: time.Now().In(time.FixedZone("offset", 3600)),
			Message: text, Endpoint: strings.Repeat("a", 800), Duration: 10, Generation: 7,
		})
		if err != nil || len(record.Line) > MaxEventBytes || !record.Event.Truncated || record.Event.OriginalBytes != len(text) {
			t.Fatal("serialized cap/truncation metadata", len(record.Line), err)
		}
		var decoded Event
		if err := json.Unmarshal([]byte(record.Line), &decoded); err != nil || decoded.ID != EventListener || decoded.SchemaVersion != 1 ||
			decoded.Generation != 7 || decoded.Timestamp.Location() != time.UTC {
			t.Fatal("structured schema/UTC lost", decoded, err)
		}
	}
	record, err := EncodeEvent(Event{ID: EventLegacy, Severity: SevInfo, Message: strings.Repeat("a", MaxEventBytes)})
	if err != nil || len(record.Line) != MaxEventBytes {
		t.Fatal("ASCII event must exercise exact 64-KiB boundary", len(record.Line), err)
	}
	for _, event := range []Event{{ID: 0}, {ID: 1, Severity: 8}, {ID: 1, Duration: -1}, {ID: 1, Timestamp: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}} {
		if _, err := EncodeEvent(event); err == nil {
			t.Fatal("invalid event accepted", event)
		}
	}
}

func TestEventRedactionAcrossFieldsAndDebug(t *testing.T) {
	for _, text := range []string{
		"password=hunter2", "secret: hunter2", "--password hunter2", "SASL hunter2", "ticket hunter2",
		"Authorization: hunter2", "keytab bytes hunter2", "raw LDAP hunter2", "ldap://user:hunter2@example.test", "-----BEGIN PRIVATE KEY----- hunter2",
	} {
		record, err := EncodeEvent(Event{
			ID: EventLegacy, Severity: SevDebug, Message: text, Endpoint: text, Component: text, CorrelationID: text,
			Instance: text, Outcome: text, ErrorCode: text,
		})
		if err != nil || strings.Contains(record.Line, "hunter2") || !strings.Contains(record.Line, "redacted") {
			t.Fatal("credential leaked from event", record.Line, err)
		}
	}
}
