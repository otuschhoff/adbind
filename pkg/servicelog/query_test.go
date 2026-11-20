package servicelog

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func testEvent(message string) logging.Event {
	return logging.Event{
		SchemaVersion: 1, Timestamp: time.Date(2026, 10, 9, 6, 0, 0, 0, time.UTC),
		Severity: logging.SevInfo, ID: logging.EventLegacy, Instance: "adbind-demo", Generation: 8,
		Component: "ldap", CorrelationID: "abc", Endpoint: "dc.example", Outcome: "success",
		Duration: 42, ErrorCode: "OK", Message: message,
	}
}

func TestFilterValidationAndInclusiveMatching(t *testing.T) {
	now := time.Date(2026, 10, 9, 6, 10, 0, 0, time.UTC)
	for _, opts := range []Options{
		{Lines: -1},
		{Lines: MaxTailBytes + 1},
		{Since: "yesterday"},
		{Since: "-1m ago"},
		{Until: "0s ago"},
		{Since: "2026-10-09T06:10:00Z", Until: "2026-10-09T06:00:00Z"},
		{Priority: "8"},
		{Priority: "info..err"},
		{Priority: "err.."},
		{Priority: "1..2..3"},
		{Grep: "["},
		{Grep: strings.Repeat("a", 4097)},
		{Component: strings.Repeat("a", 129)},
	} {
		if err := ValidateOptions(opts, now); err == nil {
			t.Errorf("accepted invalid options: %+v", opts)
		}
	}
	for _, p := range []string{"info", "6", "err..info", "3..6", "warning..debug", "notice..informational", ""} {
		f, err := compile(Options{
			Since: "10m ago", Until: "2026-10-09T08:00:00+02:00",
			Priority: p, Component: "ldap", EventID: logging.EventLegacy, Grep: "^matched$",
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		if !f.match(testEvent("matched")) || f.match(testEvent("unmatched")) {
			t.Errorf("priority %s did not match expected filtered event", p)
		}
	}
	for _, p := range []string{
		"emerg", "panic", "alert", "crit", "critical", "err", "error", "warn", "warning",
		"notice", "info", "informational", "debug", "0", "7",
	} {
		if _, err := priority(p); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDecodePreservesShapeAndRedaction(t *testing.T) {
	e := testEvent("complete")
	e.Truncated, e.OriginalBytes, e.Dropped = true, 125, 3
	record, err := logging.EncodeEvent(e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decode([]byte(record.Line))
	if err != nil || got != record.Event {
		t.Fatalf("event shape changed: %+v, %v", got, err)
	}
	e.Message = "password=do-not-expose"
	data, _ := json.Marshal(e)
	got, err = decode(data)
	if err != nil || strings.Contains(got.Message, "do-not-expose") {
		t.Fatalf("redaction boundary failed: %+v %v", got, err)
	}
	for _, data := range [][]byte{[]byte("{}"), []byte("null"), []byte("{"), []byte(strings.Repeat("x", logging.MaxEventBytes+1))} {
		if _, err := decode(data); !errors.Is(err, ErrCorrupt) {
			t.Errorf("invalid event not corrupt: %v", err)
		}
	}
}

func TestTailBoundAndCallback(t *testing.T) {
	history := &tail{lines: 2}
	for _, m := range []string{"one", "two", "three"} {
		if err := history.add(testEvent(m), 600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	err := history.emit(context.Background(), func(e logging.Event) error { got = append(got, e.Message); return nil })
	if err != nil || strings.Join(got, ",") != "two,three" {
		t.Fatalf("tail: %v %v", got, err)
	}
	history = &tail{lines: 1000}
	if err := history.add(testEvent("large"), MaxTailBytes); err != nil {
		t.Fatal(err)
	}
	if err := history.add(testEvent("next"), 1); err != nil {
		t.Fatal(err)
	}
	if err := history.emit(context.Background(), func(logging.Event) error { t.Error("oversized tail output"); return nil }); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	history = &tail{lines: 2}
	if err := history.add(testEvent("large"), MaxTailBytes); err != nil {
		t.Fatal(err)
	}
	if err := history.add(testEvent("small-1"), 1); err != nil {
		t.Fatal(err)
	}
	if err := history.add(testEvent("small-2"), 1); err != nil {
		t.Fatal(err)
	}
	if err := history.emit(context.Background(), func(logging.Event) error { return nil }); err != nil {
		t.Fatalf("intermediate oversized tail poisoned a valid final tail: %v", err)
	}
	stop := errors.New("callback failure")
	if err := Query(context.Background(), Source{Kind: "invalid"}, Options{}, func(logging.Event) error { return stop }); err == nil {
		t.Fatal("invalid source accepted")
	}
}
