package syntax

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

const (
	adTimeDisplayLayout = "2006-01-02 15:04:05 UTC"
	hoursPerDay         = 24
	daysPerMonth        = 30
	daysPerYear         = 365
	asciiControlLimit   = 0x20
)

// FormatHumanAge formats a duration relative to now (positive = past,
// negative = future) as a compact human-readable string.
func FormatHumanAge(d time.Duration) string {
	future := d < 0
	if future {
		if d == math.MinInt64 {
			d = math.MaxInt64
		} else {
			d = -d
		}
	}
	if d < time.Minute {
		return "just now"
	}
	span := formatAgeSpan(d)
	if future {
		return "in " + span
	}
	return span + " ago"
}

func formatAgeSpan(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	day := hoursPerDay * time.Hour
	if d < day {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	days := int(d / day)
	if days < daysPerMonth {
		return fmt.Sprintf("%dd", days)
	}
	if days < daysPerYear {
		return fmt.Sprintf("%dmo", days/daysPerMonth)
	}
	years := days / daysPerYear
	months := (days % daysPerYear) / daysPerMonth
	if months == 0 {
		return fmt.Sprintf("%dy", years)
	}
	return fmt.Sprintf("%dy %dmo", years, months)
}

// FormatAttribute decodes a raw Active Directory attribute value into both a
// human-readable formatted string and a safe raw representation. Timestamps
// are formatted relative to now.
func FormatAttribute(attr string, raw []byte, now time.Time) (string, string) {
	lower := strings.ToLower(strings.TrimSpace(attr))
	if isForceBinaryAttr(lower) {
		label := fmt.Sprintf("<binary: %d bytes>", len(raw))
		return label, label
	}
	if dec, ok := formatBinaryAttr(lower, raw, now); ok {
		return dec, FormatRawBytes(raw)
	}
	if !utf8.Valid(raw) || hasControlBytes(raw) {
		rawText := FormatRawBytes(raw)
		return rawText, rawText
	}
	text := string(raw)
	if dec, ok := formatKnownTextAttr(lower, text, now); ok {
		return dec, text
	}
	if ts, ok := formatGeneralizedTime(text, now); ok {
		return ts, text
	}
	return text, text
}

func isForceBinaryAttr(lower string) bool {
	switch lower {
	case "msds-keycredentiallink", "mspkiaccountcredentials", "mspkidpapimasterkeys":
		return true
	default:
		return false
	}
}

func isFileTimeAttr(lower string) bool {
	switch lower {
	case "pwdlastset",
		"lastlogon",
		"lastlogontimestamp",
		"lastlogoff",
		"accountexpires",
		"badpasswordtime",
		"lockouttime",
		"msds-userpasswordexpirytimecomputed",
		"mspkiroamingtimestamp":
		return true
	default:
		return false
	}
}

func hasControlBytes(b []byte) bool {
	for _, c := range b {
		if c < asciiControlLimit && c != '\t' && c != '\n' && c != '\r' {
			return true
		}
	}
	return false
}

func formatBinaryAttr(lower string, raw []byte, now time.Time) (string, bool) {
	if lower == "logonhours" {
		decoded, err := DecodeLogonHours(raw)
		return decoded, err == nil
	}
	if lower == "mspkiroamingtimestamp" && len(raw) == binaryFileTimeBytes {
		t, never, err := DecodeBinaryFileTime(raw)
		if err != nil {
			return "", false
		}
		if never {
			return formattedNever, true
		}
		return formatAttrTimestamp(t, now), true
	}
	if strings.HasSuffix(lower, "guid") {
		if g, err := secdesc.DecodeGUID(raw); err == nil {
			return g.String(), true
		}
	}
	if lower == "objectsid" || lower == "sidhistory" || strings.HasSuffix(lower, "sid") {
		if sid, consumed, err := secdesc.DecodeSID(raw); err == nil && consumed == len(raw) {
			return sid.String(), true
		}
	}
	return "", false
}

func formatKnownTextAttr(lower, text string, now time.Time) (string, bool) {
	switch lower {
	case "useraccountcontrol":
		return formatSyntaxBitmask(text, DecodeUserAccountControl)
	case "grouptype":
		return formatGroupType(text)
	case "samaccounttype":
		return formatSAMAccountType(text)
	case "instancetype":
		return formatSyntaxBitmask(text, DecodeInstanceType)
	case "msds-supportedencryptiontypes":
		return formatSyntaxBitmask(text, DecodeSupportedEncryptionTypes)
	case "systemflags":
		return formatSystemFlags(text)
	case "countrycode":
		return formatCountryCode(text)
	case "msexchtextmessagingstate":
		return formatTextMessagingState(text)
	}
	if strings.HasPrefix(lower, "msexchrecipientdisplaytype") {
		return formatRecipientDisplayType(text)
	}
	if isFileTimeAttr(lower) {
		return formatNamedFileTimeAttr(lower, text, now)
	}
	return "", false
}

func formatSyntaxBitmask(text string, decode func(uint32) []string) (string, bool) {
	n, err := strconv.ParseUint(text, decimalBase, uint32BitSize)
	if err != nil {
		return "", false
	}
	names := decode(uint32(n))
	if len(names) == 0 {
		return text, true
	}
	return strings.Join(names, " | "), true
}

func formatCountryCode(text string) (string, bool) {
	n, err := strconv.ParseUint(text, decimalBase, uint32BitSize)
	if err != nil {
		return "", false
	}
	if n == 0 {
		return "not set", true
	}
	return DecodeCountryCode(uint32(n))
}

func formatRecipientDisplayType(text string) (string, bool) {
	n, err := strconv.ParseInt(text, decimalBase, uint32BitSize)
	if err != nil {
		return "", false
	}
	return DecodeRecipientDisplayType(int32(n))
}

func formatTextMessagingState(text string) (string, bool) {
	n, err := strconv.ParseInt(text, decimalBase, int64BitSize)
	if err != nil {
		return "", false
	}
	return DecodeTextMessagingState(n), true
}

func formatSystemFlags(text string) (string, bool) {
	n, err := strconv.ParseInt(text, decimalBase, uint32BitSize)
	if err != nil {
		return "", false
	}
	names := DecodeSystemFlags(uint32(n)) //nolint:gosec // AD stores systemFlags as a signed 32-bit bitmask.
	if len(names) == 0 {
		return text, true
	}
	return strings.Join(names, " | "), true
}

func formatGroupType(text string) (string, bool) {
	n, err := strconv.ParseInt(text, decimalBase, uint32BitSize)
	if err != nil {
		return "", false
	}
	return strings.Join(DecodeGroupTypeLabels(uint32(n)), " | "), true //nolint:gosec // AD stores groupType as a signed 32-bit bitmask.
}

func formatSAMAccountType(text string) (string, bool) {
	n, err := strconv.ParseUint(text, decimalBase, uint32BitSize)
	if err != nil {
		return "", false
	}
	return LookupSAMAccountType(uint32(n))
}

func formatNamedFileTimeAttr(lower, text string, now time.Time) (string, bool) {
	t, never, err := ParseFileTime(text)
	if err != nil {
		return "", false
	}
	if never {
		if text == "0" {
			switch lower {
			case "pwdlastset":
				return "must change at next logon", true
			case "lockouttime":
				return "not locked", true
			}
		}
		return formattedNever, true
	}
	return formatAttrTimestamp(t, now), true
}

func formatGeneralizedTime(text string, now time.Time) (string, bool) {
	parsed, err := ParseGeneralizedTime(text)
	if err != nil {
		return "", false
	}
	return formatAttrTimestamp(parsed, now), true
}

func formatAttrTimestamp(t, now time.Time) string {
	return t.UTC().Format(adTimeDisplayLayout) + " (" + FormatHumanAge(now.UTC().Sub(t.UTC())) + ")"
}
