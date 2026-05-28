package domain

import (
	"testing"
	"time"
)

func TestParseSIDFromString(t *testing.T) {
	sid, err := ParseSID("S-1-5-21-5-7-6-500")
	if err != nil {
		t.Fatalf("ParseSID returned error: %v", err)
	}
	if sid != SID("S-1-5-21-5-7-6-500") {
		t.Fatalf("ParseSID = %q, want %q", sid, SID("S-1-5-21-5-7-6-500"))
	}
}

func TestParseSIDFromBinary(t *testing.T) {
	// S-1-5-21-5-7-6
	raw := []byte{
		0x01, 0x04,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
		0x15, 0x00, 0x00, 0x00,
		0x05, 0x00, 0x00, 0x00,
		0x07, 0x00, 0x00, 0x00,
		0x06, 0x00, 0x00, 0x00,
	}

	sid, err := ParseSID(raw)
	if err != nil {
		t.Fatalf("ParseSID(binary) returned error: %v", err)
	}
	if sid != SID("S-1-5-21-5-7-6") {
		t.Fatalf("ParseSID(binary) = %q, want %q", sid, SID("S-1-5-21-5-7-6"))
	}
}

func TestParseGUID(t *testing.T) {
	raw := []byte{0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0xaa, 0xbb, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	g, err := ParseGUID(raw)
	if err != nil {
		t.Fatalf("ParseGUID returned error: %v", err)
	}
	if g != GUID("12345678-1234-5678-aabb-001122334455") {
		t.Fatalf("ParseGUID = %q, want %q", g, GUID("12345678-1234-5678-aabb-001122334455"))
	}
}

func TestParseGeneralizedTime(t *testing.T) {
	ts, err := ParseGeneralizedTime("20260527123045Z")
	if err != nil {
		t.Fatalf("ParseGeneralizedTime returned error: %v", err)
	}
	parsed := time.Time(ts)
	if parsed.Year() != 2026 || parsed.Month() != 5 || parsed.Day() != 27 {
		t.Fatalf("unexpected parsed date: %s", parsed)
	}
}

func TestParseFileTime(t *testing.T) {
	t.Run("normal value", func(t *testing.T) {
		// 2026-05-27 12:30:45 UTC in FILETIME ticks.
		ts, err := ParseFileTime("133929666450000000")
		if err != nil {
			t.Fatalf("ParseFileTime returned error: %v", err)
		}
		parsed := time.Time(ts)
		if parsed.Year() != 2025 || parsed.Month() != 5 || parsed.Day() != 29 {
			t.Fatalf("unexpected parsed filetime date: %s", parsed)
		}
	})

	t.Run("never sentinel", func(t *testing.T) {
		ts, err := ParseFileTime("9223372036854775807")
		if err != nil {
			t.Fatalf("ParseFileTime returned error: %v", err)
		}
		if !time.Time(ts).IsZero() {
			t.Fatalf("expected zero time for sentinel value, got %s", time.Time(ts))
		}
	})

	t.Run("invalid", func(t *testing.T) {
		if _, err := ParseFileTime("not-a-number"); err == nil {
			t.Fatal("expected ParseFileTime to fail for invalid input")
		}
	})
}
