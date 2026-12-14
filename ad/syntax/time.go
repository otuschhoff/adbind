// Package syntax provides pure, bounded, dependency-free codecs for standard
// Active Directory attribute syntaxes (Windows FILETIME, GeneralizedTime,
// negative 100ns AD durations, mixed-endian objectGUIDs, bitmask flag tables,
// and UTF-16LE unicodePwd encoding).
package syntax

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ErrMalformed indicates an invalid, out-of-range, or unsupported AD syntax value.
var ErrMalformed = errors.New("malformed AD syntax")

// FileTimeNever is the Active Directory sentinel Windows FILETIME value
// meaning "never expires" (9223372036854775807).
const FileTimeNever int64 = math.MaxInt64

const (
	// windowsToUnixEpochSeconds is the number of seconds between
	// 1601-01-01T00:00:00Z (Windows FILETIME epoch) and 1970-01-01T00:00:00Z.
	windowsToUnixEpochSeconds int64 = 11644473600
	ticksPerSecond            int64 = 10_000_000
	nanosPerTick              int64 = 100
	maxFileTimeSec            int64 = math.MaxInt64 / ticksPerSecond
	maxFileTimeRemTicks       int64 = math.MaxInt64 % ticksPerSecond
	minDisplayUnixSec         int64 = -62135596800  // 0001-01-01T00:00:00Z
	maxDisplayUnixSec         int64 = 253402300799  // 9999-12-31T23:59:59Z
	maxFileTimeString               = "9223372036854775807"
	decimalBase                     = 10
	int64BitSize                    = 64

	adGeneralizedTimeFracLayout = "20060102150405.0Z"
	adGeneralizedTimeLayout     = "20060102150405Z"
)

// ParseFileTime parses a decimal Windows FILETIME string (100-nanosecond
// intervals since 1601-01-01T00:00:00Z). Active Directory sentinel values "0"
// and "9223372036854775807" (MaxInt64) return (time.Time{}, true, nil).
func ParseFileTime(raw string) (time.Time, bool, error) {
	ticks, err := strconv.ParseInt(raw, decimalBase, int64BitSize)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%w: invalid FILETIME %q", ErrMalformed, raw)
	}
	if ticks < 0 {
		return time.Time{}, false, fmt.Errorf("%w: negative FILETIME %q", ErrMalformed, raw)
	}
	if ticks == 0 || ticks == math.MaxInt64 {
		return time.Time{}, true, nil
	}
	sec := ticks/ticksPerSecond - windowsToUnixEpochSeconds
	nsec := (ticks % ticksPerSecond) * nanosPerTick
	return time.Unix(sec, nsec).UTC(), false, nil
}

// FormatFileTime formats t as a decimal Windows FILETIME string. A zero time
// or a time before 1601-01-01T00:00:00Z formats as "0". Times beyond the
// representable int64 FILETIME range clamp to "9223372036854775807".
func FormatFileTime(t time.Time) string {
	return strconv.FormatInt(TimeToFileTime(t), decimalBase)
}

// TimeToFileTime converts t into Windows FILETIME 100-nanosecond ticks since
// 1601-01-01T00:00:00Z. A zero time or a time before the Windows epoch returns
// 0; times beyond the representable int64 range clamp to math.MaxInt64.
func TimeToFileTime(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	utc := t.UTC()
	unixSec := utc.Unix()
	if unixSec > maxFileTimeSec-windowsToUnixEpochSeconds {
		return math.MaxInt64
	}
	sec := unixSec + windowsToUnixEpochSeconds
	if sec < 0 {
		return 0
	}
	subTicks := int64(utc.Nanosecond()) / nanosPerTick
	if sec == maxFileTimeSec && subTicks >= maxFileTimeRemTicks {
		return math.MaxInt64
	}
	return sec*ticksPerSecond + subTicks
}

// ParseExpirySpec parses an Active Directory accountExpires specification:
//   - "never" (case-insensitive) -> (math.MaxInt64, zero, true, nil)
//   - relative duration (e.g. "30d", "+2w", "6mo", "1y", "12h") -> now + dur
//   - absolute date/timestamp ("YYYY-MM-DD" as 23:59:59 UTC, "YYYY-MM-DD HH:MM[:SS]",
//     "YYYY-MM-DDTHH:MM[:SS]", or RFC3339).
func ParseExpirySpec(spec string, now time.Time) (int64, time.Time, bool, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return 0, time.Time{}, false, fmt.Errorf("%w: expiry value cannot be blank", ErrMalformed)
	}
	if strings.EqualFold(trimmed, "never") {
		return math.MaxInt64, time.Time{}, true, nil
	}
	if dur, ok := parseExpiryRelativeDuration(trimmed); ok {
		if dur <= 0 {
			return 0, time.Time{}, false, fmt.Errorf("%w: relative expiry duration must be positive", ErrMalformed)
		}
		target := now.UTC().Add(dur).Truncate(time.Second)
		return TimeToFileTime(target), target, false, nil
	}
	if target, ok := parseExpiryAbsolute(trimmed); ok {
		return TimeToFileTime(target), target, false, nil
	}
	return 0, time.Time{}, false, fmt.Errorf("%w: invalid expiry %q", ErrMalformed, spec)
}

func parseExpiryAbsolute(s string) (time.Time, bool) {
	const (
		endOfDayHour   = 23
		endOfDayMinute = 59
		endOfDaySecond = 59
	)
	if d, err := time.Parse(time.DateOnly, s); err == nil {
		return time.Date(d.Year(), d.Month(), d.Day(), endOfDayHour, endOfDayMinute, endOfDaySecond, 0, time.UTC), true
	}
	for _, layout := range [...]string{
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04",
		"2006-01-02 15:04",
	} {
		if parsed, err := time.Parse(layout, s); err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseExpiryRelativeDuration(s string) (time.Duration, bool) {
	s = strings.TrimPrefix(s, "+")
	if s == "" {
		return 0, false
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d, true
	}
	var total time.Duration
	for len(s) > 0 {
		part, rest, ok := nextExpiryDurationPart(s)
		if !ok || part > math.MaxInt64-total {
			return 0, false
		}
		total += part
		s = rest
	}
	return total, true
}

func nextExpiryDurationPart(s string) (time.Duration, string, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i == len(s) {
		return 0, "", false
	}
	n, err := strconv.ParseInt(s[:i], decimalBase, int64BitSize)
	if err != nil || n < 0 {
		return 0, "", false
	}
	s = s[i:]
	j := 0
	for j < len(s) && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z')) {
		j++
	}
	if j == 0 {
		return 0, "", false
	}
	step, ok := expiryUnitDuration(strings.ToLower(s[:j]))
	if !ok || n > int64(math.MaxInt64/step) {
		return 0, "", false
	}
	return time.Duration(n) * step, s[j:], true
}

func expiryUnitDuration(unit string) (time.Duration, bool) {
	const (
		hoursPerDay  = 24
		daysPerWeek  = 7
		daysPerMonth = 30
		daysPerYear  = 365
	)
	switch unit {
	case "s":
		return time.Second, true
	case "m":
		return time.Minute, true
	case "h":
		return time.Hour, true
	case "d":
		return hoursPerDay * time.Hour, true
	case "w":
		return daysPerWeek * hoursPerDay * time.Hour, true
	case "mo":
		return daysPerMonth * hoursPerDay * time.Hour, true
	case "y":
		return daysPerYear * hoursPerDay * time.Hour, true
	default:
		return 0, false
	}
}

// ParseGeneralizedTime parses an Active Directory GeneralizedTime string in
// UTC ("20060102150405.0Z" or "20060102150405Z").
func ParseGeneralizedTime(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, fmt.Errorf("%w: empty GeneralizedTime", ErrMalformed)
	}
	if t, err := time.Parse(adGeneralizedTimeFracLayout, raw); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(adGeneralizedTimeLayout, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("%w: invalid GeneralizedTime %q", ErrMalformed, raw)
}

// ParseADDuration parses an Active Directory negative 100-nanosecond interval
// string (such as maxPwdAge, minPwdAge, lockoutDuration, or
// lockOutObservationWindow) into a positive time.Duration. The sentinel values
// "0" and "-9223372036854775808" (MinInt64) return (0, true, nil) without
// overflowing int64.
func ParseADDuration(raw string) (time.Duration, bool, error) {
	ticks, err := strconv.ParseInt(raw, decimalBase, int64BitSize)
	if err != nil {
		return 0, false, fmt.Errorf("%w: invalid AD duration %q", ErrMalformed, raw)
	}
	if ticks == 0 || ticks == math.MinInt64 {
		return 0, true, nil
	}
	if ticks > 0 {
		return 0, false, fmt.Errorf("%w: AD duration must be non-positive: %q", ErrMalformed, raw)
	}
	// ticks is strictly in (MinInt64, 0), so -ticks cannot overflow int64.
	posTicks := -ticks
	if posTicks > math.MaxInt64/nanosPerTick {
		return 0, false, fmt.Errorf("%w: AD duration %q overflows time.Duration", ErrMalformed, raw)
	}
	return time.Duration(posTicks * nanosPerTick), false, nil
}

// FormatExpiryDate formats an AD decimal Windows FILETIME string (such as
// accountExpires or lockoutTime) as "never" or "YYYY-MM-DD (<age>)" relative
// to now. Malformed or out-of-range (outside years 0001..9999) inputs are
// returned verbatim with expired=false, never=false.
func FormatExpiryDate(raw string, now time.Time) (label string, expired, never bool) {
	t, isNever, err := ParseFileTime(strings.TrimSpace(raw))
	if err != nil {
		return raw, false, false
	}
	if isNever {
		return "never", false, true
	}
	if unix := t.Unix(); unix < minDisplayUnixSec || unix > maxDisplayUnixSec {
		return raw, false, false
	}
	return t.UTC().Format(time.DateOnly) + " (" + FormatHumanAge(now.UTC().Sub(t.UTC())) + ")", t.Before(now.UTC()), false
}

// FormatGeneralizedTimeWithAge formats an AD GeneralizedTime (or RFC3339
// fallback) timestamp as "YYYY-MM-DD (<age>)" relative to now. Unparseable
// inputs are returned verbatim.
func FormatGeneralizedTimeWithAge(raw string, now time.Time) string {
	parsed, err := ParseGeneralizedTime(raw)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			return raw
		}
	}
	return parsed.UTC().Format(time.DateOnly) + " (" + FormatHumanAge(now.UTC().Sub(parsed.UTC())) + ")"
}

// IsLockedOut reports whether an AD lockoutTime attribute string indicates an
// active lockout (non-empty and not "0").
func IsLockedOut(lockoutTime string) bool {
	trimmed := strings.TrimSpace(lockoutTime)
	return trimmed != "" && trimmed != "0"
}
