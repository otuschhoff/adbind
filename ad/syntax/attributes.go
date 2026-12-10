package syntax

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

const (
	logonHoursBytes     = 21
	logonHoursDays      = 7
	logonHoursPerDay    = 24
	logonHoursTotalBits = logonHoursDays * logonHoursPerDay
	bitsPerByte         = 8
	binaryFileTimeBytes = 8
	uint32BitSize       = 32
	minSaneFileTimeYear = 1970
	maxSaneFileTimeYear = 2999
	formattedNever      = "never"
)

// DecodeLogonHours decodes a 21-byte Active Directory UTC logonHours bitmap
// (168 bits starting at Sunday 00:00 UTC, LSB first within each byte) into a
// human-readable schedule summary.
func DecodeLogonHours(raw []byte) (string, error) {
	if len(raw) != logonHoursBytes {
		return "", fmt.Errorf("%w: logonHours must be %d bytes, got %d", ErrMalformed, logonHoursBytes, len(raw))
	}
	setBits := 0
	for _, b := range raw {
		for bit := range bitsPerByte {
			if b&(1<<bit) != 0 {
				setBits++
			}
		}
	}
	switch setBits {
	case 0:
		return "no hours permitted", nil
	case logonHoursTotalBits:
		return "all hours (24x7 UTC)", nil
	}

	dayNames := [logonHoursDays]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
	var parts []string
	for day := range logonHoursDays {
		if summary := formatLogonDay(raw, day); summary != "" {
			parts = append(parts, dayNames[day]+" "+summary)
		}
	}
	return strings.Join(parts, ", ") + " UTC", nil
}

func formatLogonDay(raw []byte, day int) string {
	var ranges []string
	start := -1
	for hour := range logonHoursPerDay {
		bitIndex := day*logonHoursPerDay + hour
		isSet := raw[bitIndex/bitsPerByte]&(1<<(bitIndex%bitsPerByte)) != 0
		if isSet && start < 0 {
			start = hour
		} else if !isSet && start >= 0 {
			ranges = append(ranges, fmt.Sprintf("%02d:00-%02d:00", start, hour))
			start = -1
		}
	}
	if start >= 0 {
		ranges = append(ranges, fmt.Sprintf("%02d:00-24:00", start))
	}
	return strings.Join(ranges, ",")
}

// DecodeBinaryFileTime decodes an 8-byte binary Windows FILETIME value (such
// as msPKIRoamingTimeStamp). Sentinel values 0 and MaxInt64 return
// (time.Time{}, true, nil). Big-endian encoding (used by msPKIRoamingTimeStamp)
// is tried first when it yields a calendar year in [1601, 9999], falling back
// to little-endian Windows FILETIME order otherwise.
func DecodeBinaryFileTime(raw []byte) (time.Time, bool, error) {
	if len(raw) != binaryFileTimeBytes {
		return time.Time{}, false, fmt.Errorf("%w: binary FILETIME must be %d bytes, got %d", ErrMalformed, binaryFileTimeBytes, len(raw))
	}
	be := binary.BigEndian.Uint64(raw)
	le := binary.LittleEndian.Uint64(raw)
	if be == 0 || be == math.MaxInt64 || le == math.MaxInt64 {
		return time.Time{}, true, nil
	}
	if t, ok := ticksToSaneTime(be); ok {
		return t, false, nil
	}
	if t, ok := ticksToSaneTime(le); ok {
		return t, false, nil
	}
	return time.Time{}, false, fmt.Errorf("%w: binary FILETIME out of representable range", ErrMalformed)
}

func ticksToSaneTime(ticks uint64) (time.Time, bool) {
	if ticks == 0 || ticks > math.MaxInt64 {
		return time.Time{}, false
	}
	signed := int64(ticks)
	sec := signed/ticksPerSecond - windowsToUnixEpochSeconds
	nsec := (signed % ticksPerSecond) * nanosPerTick
	t := time.Unix(sec, nsec).UTC()
	year := t.Year()
	if year < minSaneFileTimeYear || year > maxSaneFileTimeYear {
		return time.Time{}, false
	}
	return t, true
}

// FormatAttributeValue formats known Active Directory attribute values into a
// human-readable string. If attrName is unrecognized or raw cannot be decoded
// for that attribute's syntax, it returns ("", false).
func FormatAttributeValue(attrName string, raw []byte) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(attrName)) {
	case "useraccountcontrol":
		return formatUint32Flags(raw, DecodeUserAccountControl)
	case "grouptype":
		v, ok := parseADUint32(raw)
		if !ok {
			return "", false
		}
		return FormatGroupType(v), true
	case "instancetype":
		return formatUint32Flags(raw, DecodeInstanceType)
	case "systemflags":
		v, ok := parseADUint32(raw)
		if !ok {
			return "", false
		}
		return FormatSystemFlags(v), true
	case "countrycode":
		return formatCountryCodeAttr(raw)
	case "msexchrecipientdisplaytype":
		return formatRecipientDisplayTypeAttr(raw)
	case "msexchtextmessagingstate":
		return formatTextMessagingStateAttr(raw)
	case "msds-supportedencryptiontypes":
		return formatUint32Flags(raw, DecodeSupportedEncryptionTypes)
	case "samaccounttype":
		v, ok := parseADUint32(raw)
		if !ok {
			return "", false
		}
		return DecodeSAMAccountType(v), true
	case "objectguid":
		s, err := FormatGUID(raw)
		return s, err == nil
	case "objectsid", "sidhistory":
		sid, consumed, err := secdesc.DecodeSID(raw)
		if err != nil || consumed != len(raw) {
			return "", false
		}
		return sid.String(), true
	case "logonhours":
		s, err := DecodeLogonHours(raw)
		return s, err == nil
	case "lastlogon", "lastlogontimestamp", "pwdlastset", "accountexpires", "badpasswordtime", "lockouttime":
		return formatFileTimeAttr(string(raw))
	case "mspkiroamingtimestamp":
		return formatBinaryFileTimeAttr(raw)
	case "whencreated", "whenchanged":
		t, err := ParseGeneralizedTime(string(raw))
		if err != nil {
			return "", false
		}
		return t.Format(time.RFC3339), true
	case "maxpwdage", "minpwdage", "lockoutduration", "lockoutobservationwindow":
		return formatADDurationAttr(string(raw))
	default:
		return "", false
	}
}

func parseADUint32(raw []byte) (uint32, bool) {
	s := string(raw)
	if v, err := strconv.ParseUint(s, decimalBase, uint32BitSize); err == nil {
		return uint32(v), true
	}
	// Active Directory stores signed 32-bit values (such as groupType and
	// systemFlags with bit 31 set) as negative decimal integers.
	if signed, err := strconv.ParseInt(s, decimalBase, uint32BitSize); err == nil {
		return uint32(signed), true //nolint:gosec // Intentional two's-complement bitmask reinterpretation.
	}
	return 0, false
}

func formatUint32Flags(raw []byte, decode func(uint32) []string) (string, bool) {
	v, ok := parseADUint32(raw)
	if !ok {
		return "", false
	}
	names := decode(v)
	if len(names) == 0 {
		return fmt.Sprintf("0x%08x", v), true
	}
	return fmt.Sprintf("0x%08x (%s)", v, strings.Join(names, "|")), true
}

func formatFileTimeAttr(raw string) (string, bool) {
	t, never, err := ParseFileTime(raw)
	if err != nil {
		return "", false
	}
	if never {
		return formattedNever, true
	}
	return t.Format(time.RFC3339), true
}

func formatBinaryFileTimeAttr(raw []byte) (string, bool) {
	t, never, err := DecodeBinaryFileTime(raw)
	if err != nil {
		return "", false
	}
	if never {
		return formattedNever, true
	}
	return t.Format(time.RFC3339), true
}

func formatADDurationAttr(raw string) (string, bool) {
	d, never, err := ParseADDuration(raw)
	if err != nil {
		return "", false
	}
	if never {
		return formattedNever, true
	}
	return d.String(), true
}
