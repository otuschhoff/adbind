package stats

import (
	"regexp"
	"strings"
	"testing"
)

func TestDCStatsHeaderAndDataLineFormat(t *testing.T) {
	header := dcStatsHeaderLine("all")
	for _, want := range []string{"dc", "cat", "method", "op", "count", "errors", "avg"} {
		if !strings.Contains(header, want) {
			t.Fatalf("header missing %q: %q", want, header)
		}
	}

	line := dcStatsDataLine("all", "dc1.example.com", "ldap", "search", "group-members", 42, 3, "0.2 ms")
	integerColumns := regexp.MustCompile(`\s42\s+3\s`)
	if !integerColumns.MatchString(line) {
		t.Fatalf("expected integer count/errors columns in line: %q", line)
	}
}

func TestFormatDCAvgDurationMs_BelowThresholdUsesMarker(t *testing.T) {
	got := formatDCAvgDurationMs(49_000, 1)
	if got != "  <   " {
		t.Fatalf("formatDCAvgDurationMs(49000,1) = %q, want %q", got, "  <   ")
	}
}

func TestFormatDCAvgDurationMs_ZeroUsesEmptyString(t *testing.T) {
	got := formatDCAvgDurationMs(0, 1)
	if got != "" {
		t.Fatalf("formatDCAvgDurationMs(0,1) = %q, want empty string", got)
	}
}

func TestFormatDCAvgDurationMs_AtThresholdFormatsMilliseconds(t *testing.T) {
	got := formatDCAvgDurationMs(50_000, 1)
	if got != "0.1 ms" {
		t.Fatalf("formatDCAvgDurationMs(50000,1) = %q, want %q", got, "0.1 ms")
	}
}
