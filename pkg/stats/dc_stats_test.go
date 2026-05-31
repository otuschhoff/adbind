package stats

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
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
	if got != " .1 ms" {
		t.Fatalf("formatDCAvgDurationMs(50000,1) = %q, want %q", got, " .1 ms")
	}
}

func TestDCRatingScorePrefersLowerLatency(t *testing.T) {
	fast := fmt.Sprintf("fast-%d.example.com", time.Now().UnixNano())
	slow := fmt.Sprintf("slow-%d.example.com", time.Now().UnixNano())

	ObserveDCTCPHandshake(fast, "ldap_dial", 5*time.Millisecond, nil)
	ObserveDCKRBAS(fast, "dc-fast", 10*time.Millisecond, nil)
	ObserveDCLDAPQuery(fast, "rootdse", "search", 15*time.Millisecond, nil)

	ObserveDCTCPHandshake(slow, "ldap_dial", 50*time.Millisecond, nil)
	ObserveDCKRBAS(slow, "dc-slow", 60*time.Millisecond, nil)
	ObserveDCLDAPQuery(slow, "rootdse", "search", 70*time.Millisecond, nil)

	fastScore, ok := DCRatingScore(fast)
	if !ok {
		t.Fatalf("DCRatingScore(%q) returned ok=false", fast)
	}
	slowScore, ok := DCRatingScore(slow)
	if !ok {
		t.Fatalf("DCRatingScore(%q) returned ok=false", slow)
	}
	if !(fastScore < slowScore) {
		t.Fatalf("fastScore=%f slowScore=%f, want fast < slow", fastScore, slowScore)
	}
}

func TestDCRatingScoreStronglyDeratesTCPFailures(t *testing.T) {
	good := fmt.Sprintf("good-%d.example.com", time.Now().UnixNano())
	bad := fmt.Sprintf("bad-%d.example.com", time.Now().UnixNano())

	ObserveDCTCPHandshake(good, "ldap_dial", 20*time.Millisecond, nil)
	ObserveDCKRBAS(good, "dc-good", 20*time.Millisecond, nil)
	ObserveDCLDAPQuery(good, "rootdse", "search", 20*time.Millisecond, nil)

	ObserveDCTCPHandshake(bad, "ldap_dial", 20*time.Millisecond, nil)
	ObserveDCKRBAS(bad, "dc-bad", 20*time.Millisecond, nil)
	ObserveDCLDAPQuery(bad, "rootdse", "search", 20*time.Millisecond, nil)
	ObserveDCTCPHandshake(bad, "ldap_dial", 5*time.Second, fmt.Errorf("dial timeout"))

	goodScore, ok := DCRatingScore(good)
	if !ok {
		t.Fatalf("DCRatingScore(%q) returned ok=false", good)
	}
	badScore, ok := DCRatingScore(bad)
	if !ok {
		t.Fatalf("DCRatingScore(%q) returned ok=false", bad)
	}
	if !(badScore > goodScore) {
		t.Fatalf("badScore=%f goodScore=%f, want bad > good after tcp failure", badScore, goodScore)
	}
}
