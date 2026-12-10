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
	"time"
)

// ErrMalformed indicates an invalid, out-of-range, or unsupported AD syntax value.
var ErrMalformed = errors.New("malformed AD syntax")

const (
	// windowsToUnixEpochSeconds is the number of seconds between
	// 1601-01-01T00:00:00Z (Windows FILETIME epoch) and 1970-01-01T00:00:00Z.
	windowsToUnixEpochSeconds int64 = 11644473600
	ticksPerSecond            int64 = 10_000_000
	nanosPerTick              int64 = 100
	maxFileTimeSec            int64 = math.MaxInt64 / ticksPerSecond
	maxFileTimeRemTicks       int64 = math.MaxInt64 % ticksPerSecond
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
	if t.IsZero() {
		return "0"
	}
	utc := t.UTC()
	unixSec := utc.Unix()
	if unixSec > maxFileTimeSec-windowsToUnixEpochSeconds {
		return maxFileTimeString
	}
	sec := unixSec + windowsToUnixEpochSeconds
	if sec < 0 {
		return "0"
	}
	subTicks := int64(utc.Nanosecond()) / nanosPerTick
	if sec == maxFileTimeSec && subTicks >= maxFileTimeRemTicks {
		return maxFileTimeString
	}
	ticks := sec*ticksPerSecond + subTicks
	return strconv.FormatInt(ticks, decimalBase)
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
