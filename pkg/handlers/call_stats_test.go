package handlers

import (
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestFinishCallStatsDurationBounds(t *testing.T) {
	tests := []struct {
		name      string
		total     time.Duration
		breakdown callDurBreakdown
		want      callAggregate
	}{
		{name: "negative total", total: -1},
		{name: "negative cache", total: 10, breakdown: callDurBreakdown{cache: -1}},
		{name: "negative LDAP", total: 10, breakdown: callDurBreakdown{ldap: -1}},
		{
			name:      "ordinary sample",
			total:     10,
			breakdown: callDurBreakdown{cache: 2, ldap: 3},
			want:      callAggregate{count: 1, totalNs: 10, cacheNs: 2, ldapNs: 3, appNs: 5},
		},
		{
			name:      "components exceed total without signed overflow",
			total:     1,
			breakdown: callDurBreakdown{cache: math.MaxInt64, ldap: math.MaxInt64},
			want:      callAggregate{count: 1, totalNs: 1, cacheNs: math.MaxInt64, ldapNs: math.MaxInt64},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := new(protocol.WinbinddRequest)
			h := Handler{handlerState: &handlerState{
				logCallStats: true,
				callInFlight: map[*protocol.WinbinddRequest]callDurBreakdown{req: tt.breakdown},
			}}
			const cmd = protocol.WinbindCmdLookupName
			h.finishCallStats(req, cmd, tt.total)
			if len(h.callInFlight) != 0 {
				t.Fatal("completed sample was not removed")
			}
			got := h.callStats[cmd]
			if tt.want.count == 0 {
				if got != nil {
					t.Fatalf("invalid sample was recorded: %+v", got)
				}
				return
			}
			if got == nil || *got != tt.want {
				t.Fatalf("aggregate = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestAvgDurationBounds(t *testing.T) {
	tests := []struct {
		name  string
		total uint64
		count uint64
		want  time.Duration
	}{
		{name: "no samples", total: 10, want: 0},
		{name: "ordinary average", total: 10, count: 3, want: 3},
		{name: "exact maximum after division", total: math.MaxUint64, count: 2, want: math.MaxInt64},
		{name: "above maximum", total: math.MaxUint64, count: 1, want: math.MaxInt64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := avgDuration(nil, tt.total, tt.count); got != tt.want {
				t.Fatalf("average = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCallsPerHour(t *testing.T) {
	tests := []struct {
		name      string
		count     uint64
		windowSec float64
		want      int64
	}{
		{name: "zero count", count: 0, windowSec: 10, want: 0},
		{name: "zero window", count: 10, windowSec: 0, want: 0},
		{name: "one per second", count: 60, windowSec: 60, want: 3600},
		{name: "half per second", count: 1, windowSec: 2, want: 1800},
		{name: "rounded", count: 1, windowSec: 7, want: 514},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := callsPerHour(tt.count, tt.windowSec)
			if got != tt.want {
				t.Fatalf("callsPerHour(%d, %f) = %d, want %d", tt.count, tt.windowSec, got, tt.want)
			}
		})
	}
}

func TestCallStatsHeaderAndDataLineFormat(t *testing.T) {
	header := callStatsHeaderLine("all")
	if !strings.Contains(header, "calls_hr") {
		t.Fatalf("header missing calls_hr: %q", header)
	}
	if strings.Contains(header, "calls_sec") {
		t.Fatalf("header should not contain calls_sec: %q", header)
	}

	line := callStatsDataLine("all", 31, "WINBINDD_PING_DC", 42, 3600, "1.0 ms", " .2 ms", " .3 ms", " .5 ms")
	if strings.Contains(line, "calls_sec") {
		t.Fatalf("data line should not contain calls_sec: %q", line)
	}

	// Ensure calls_hr is rendered as integer (no decimal point in that column token).
	integerColumn := regexp.MustCompile(`\s3600\s`)
	if !integerColumn.MatchString(line) {
		t.Fatalf("expected integer calls_hr column in line: %q", line)
	}
}

func TestFormatAvgDurationMs_BelowThresholdUsesMarker(t *testing.T) {
	got := formatAvgDurationMs(nil, 49_000, 1)
	if got != "  <   " {
		t.Fatalf("formatAvgDurationMs(49000,1) = %q, want %q", got, "  <   ")
	}
}

func TestFormatAvgDurationMs_ZeroUsesEmptyString(t *testing.T) {
	got := formatAvgDurationMs(nil, 0, 1)
	if got != "" {
		t.Fatalf("formatAvgDurationMs(0,1) = %q, want empty string", got)
	}
}

func TestFormatAvgDurationMs_AtThresholdFormatsMilliseconds(t *testing.T) {
	got := formatAvgDurationMs(nil, 50_000, 1)
	if got != " .1 ms" {
		t.Fatalf("formatAvgDurationMs(50000,1) = %q, want %q", got, " .1 ms")
	}
}

func TestCallCommandName_Cmd23UsesLookupRIDsLabel(t *testing.T) {
	if got := callCommandName(protocol.WinbindCmdCheckMachineAccount); got != "WINBINDD_LOOKUPRIDS" {
		t.Fatalf("callCommandName(cmd23) = %q, want %q", got, "WINBINDD_LOOKUPRIDS")
	}
}

func TestCallCommandName_Cmd21UsesLookupSIDLabel(t *testing.T) {
	if got := callCommandName(21); got != "WINBINDD_LOOKUPSID" {
		t.Fatalf("callCommandName(cmd21) = %q, want %q", got, "WINBINDD_LOOKUPSID")
	}
}

func TestCallCommandName_Cmd25CompatUsesSID2XIDLabel(t *testing.T) {
	if got := callCommandName(compatWinbinddSID2XID); got != "WINBINDD_SID2XID" {
		t.Fatalf("callCommandName(cmd25 compat) = %q, want %q", got, "WINBINDD_SID2XID")
	}
}

func TestCallCommandName_Cmd46CompatUsesGetSIDAliasesLabel(t *testing.T) {
	if got := callCommandName(compatWinbinddGetSidAliases); got != "WINBINDD_GETSIDALIASES" {
		t.Fatalf("callCommandName(cmd46 compat) = %q, want %q", got, "WINBINDD_GETSIDALIASES")
	}
}
