package syntax_test

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/adbind/ad/syntax"
)

func TestFormatHumanAge(t *testing.T) {
	t.Parallel()
	if got := syntax.FormatHumanAge(30 * time.Second); got != "just now" {
		t.Fatalf("30s = %q", got)
	}
	if got := syntax.FormatHumanAge(2 * time.Hour); got != "2h ago" {
		t.Fatalf("2h = %q", got)
	}
	if got := syntax.FormatHumanAge(-48 * time.Hour); got != "in 2d" {
		t.Fatalf("-48h = %q", got)
	}
	if got := syntax.FormatHumanAge(time.Duration(math.MinInt64)); !strings.HasPrefix(got, "in ") {
		t.Fatalf("MinInt64 = %q, want future span", got)
	}
}

func TestFormatAttribute(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if f, r := syntax.FormatAttribute("msDS-KeyCredentialLink", []byte{1, 2, 3}, now); f != "<binary: 3 bytes>" || r != f {
		t.Fatalf("force binary = (%q, %q)", f, r)
	}
	if f, _ := syntax.FormatAttribute("pwdLastSet", []byte("0"), now); f != "must change at next logon" {
		t.Fatalf("pwdLastSet 0 = %q", f)
	}
	if f, _ := syntax.FormatAttribute("lockoutTime", []byte("0"), now); f != "not locked" {
		t.Fatalf("lockoutTime 0 = %q", f)
	}
	if f, _ := syntax.FormatAttribute("userAccountControl", []byte("514"), now); !strings.Contains(f, "ACCOUNTDISABLE") {
		t.Fatalf("UAC 514 = %q", f)
	}
	if f, _ := syntax.FormatAttribute(" userAccountControl ", []byte("514"), now); !strings.Contains(f, "ACCOUNTDISABLE") {
		t.Fatalf("trimmed UAC 514 = %q", f)
	}
	sid, _ := secdesc.ParseSID("S-1-5-21-1-2-3-1001")
	wire, _ := secdesc.EncodeSID(sid)
	if f, _ := syntax.FormatAttribute("objectSid", wire, now); f != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("objectSid = %q", f)
	}
	if f, _ := syntax.FormatAttribute("whenCreated", []byte("20260601100000.0Z"), now); !strings.Contains(f, "2026-06-01 10:00:00 UTC (2h ago)") {
		t.Fatalf("whenCreated = %q", f)
	}
}
