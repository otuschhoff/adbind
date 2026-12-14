package syntax_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/otuschhoff/adbind/ad/syntax"
)

func TestFileTimeParseAndFormat(t *testing.T) {
	t.Parallel()

	for _, sentinel := range []string{"0", "9223372036854775807"} {
		got, never, err := syntax.ParseFileTime(sentinel)
		if err != nil || !never || !got.IsZero() {
			t.Fatalf("ParseFileTime(%q) = (%v, %v, %v), want (zero, true, nil)", sentinel, got, never, err)
		}
	}

	// 2025-01-01T00:00:00Z = 133801632000000000
	want := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	got, never, err := syntax.ParseFileTime("133801632000000000")
	if err != nil || never || !got.Equal(want) {
		t.Fatalf("ParseFileTime(2025-01-01) = (%v, %v, %v), want (%v, false, nil)", got, never, err, want)
	}
	if formatted := syntax.FormatFileTime(want); formatted != "133801632000000000" {
		t.Fatalf("FormatFileTime(2025-01-01) = %q, want 133801632000000000", formatted)
	}
	if formatted := syntax.FormatFileTime(time.Time{}); formatted != "0" {
		t.Fatalf("FormatFileTime(zero) = %q, want 0", formatted)
	}
	if formatted := syntax.FormatFileTime(time.Date(1500, 1, 1, 0, 0, 0, 0, time.UTC)); formatted != "0" {
		t.Fatalf("FormatFileTime(pre-1601) = %q, want 0", formatted)
	}
	if formatted := syntax.FormatFileTime(time.Date(40000, 1, 1, 0, 0, 0, 0, time.UTC)); formatted != "9223372036854775807" {
		t.Fatalf("FormatFileTime(far-future) = %q, want 9223372036854775807", formatted)
	}

	// Sub-second precision (100ns tick) round-trip.
	sub := time.Date(2026, 12, 10, 14, 30, 45, 123456700, time.UTC)
	rt, never, err := syntax.ParseFileTime(syntax.FormatFileTime(sub))
	if err != nil || never || !rt.Equal(sub) {
		t.Fatalf("sub-second round-trip = (%v, %v, %v), want %v", rt, never, err, sub)
	}

	for _, bad := range []string{"", "-1", "abc", "99999999999999999999"} {
		if _, _, parseErr := syntax.ParseFileTime(bad); !errors.Is(parseErr, syntax.ErrMalformed) {
			t.Fatalf("ParseFileTime(%q) err = %v, want ErrMalformed", bad, parseErr)
		}
	}

	// TimeToFileTime and ParseExpirySpec.
	if gotTicks := syntax.TimeToFileTime(want); gotTicks != 133801632000000000 {
		t.Fatalf("TimeToFileTime = %d, want 133801632000000000", gotTicks)
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ticks, _, neverExp, err := syntax.ParseExpirySpec("never", now)
	if err != nil || !neverExp || ticks != 9223372036854775807 {
		t.Fatalf("ParseExpirySpec(never) = (%d, %v, %v)", ticks, neverExp, err)
	}
	_, expAt, neverExp, err := syntax.ParseExpirySpec("30d", now)
	if err != nil || neverExp || !expAt.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("ParseExpirySpec(30d) = (%v, %v, %v)", expAt, neverExp, err)
	}
	_, expAt, neverExp, err = syntax.ParseExpirySpec("2026-12-31", now)
	if err != nil || neverExp || !expAt.Equal(time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)) {
		t.Fatalf("ParseExpirySpec(date) = (%v, %v, %v)", expAt, neverExp, err)
	}
	for _, bad := range []string{"", "300y", "600y", "10000000d", "200y200y"} {
		if _, _, _, badErr := syntax.ParseExpirySpec(bad, now); !errors.Is(badErr, syntax.ErrMalformed) {
			t.Fatalf("ParseExpirySpec(%q) err = %v, want ErrMalformed", bad, badErr)
		}
	}
}

func TestParseGeneralizedTime(t *testing.T) {
	t.Parallel()

	want := time.Date(2026, 12, 10, 9, 15, 30, 0, time.UTC)
	for _, raw := range []string{"20261210091530.0Z", "20261210091530Z"} {
		got, err := syntax.ParseGeneralizedTime(raw)
		if err != nil || !got.Equal(want) {
			t.Fatalf("ParseGeneralizedTime(%q) = (%v, %v), want %v", raw, got, err, want)
		}
	}
	for _, bad := range []string{"", "2026-12-10T09:15:30Z", "20261210091530+0200", "invalid"} {
		if _, err := syntax.ParseGeneralizedTime(bad); !errors.Is(err, syntax.ErrMalformed) {
			t.Fatalf("ParseGeneralizedTime(%q) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestParseADDuration(t *testing.T) {
	t.Parallel()

	for _, sentinel := range []string{"0", "-9223372036854775808"} {
		d, never, err := syntax.ParseADDuration(sentinel)
		if err != nil || !never || d != 0 {
			t.Fatalf("ParseADDuration(%q) = (%v, %v, %v), want (0, true, nil)", sentinel, d, never, err)
		}
	}

	// 42 days in negative 100ns ticks = -36288000000000
	d, never, err := syntax.ParseADDuration("-36288000000000")
	if err != nil || never || d != 42*24*time.Hour {
		t.Fatalf("ParseADDuration(42d) = (%v, %v, %v), want 42d", d, never, err)
	}
	// 30 minutes = -18000000000
	d, never, err = syntax.ParseADDuration("-18000000000")
	if err != nil || never || d != 30*time.Minute {
		t.Fatalf("ParseADDuration(30m) = (%v, %v, %v), want 30m", d, never, err)
	}

	for _, bad := range []string{"", "100", "abc", "-9223372036854775807", "-99999999999999999999"} {
		if _, _, err := syntax.ParseADDuration(bad); !errors.Is(err, syntax.ErrMalformed) {
			t.Fatalf("ParseADDuration(%q) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestGUIDCodec(t *testing.T) {
	t.Parallel()

	raw := []byte{0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29}
	g, err := syntax.DecodeGUID(raw)
	if err != nil {
		t.Fatalf("DecodeGUID: %v", err)
	}
	if g.String() != "00299570-246d-11d0-a768-00aa006e0529" {
		t.Fatalf("GUID.String() = %q", g.String())
	}
	encoded := syntax.EncodeGUID(g)
	if !bytes.Equal(encoded, raw) {
		t.Fatalf("EncodeGUID = %x, want %x", encoded, raw)
	}
	formatted, err := syntax.FormatGUID(raw)
	if err != nil || formatted != "00299570-246d-11d0-a768-00aa006e0529" {
		t.Fatalf("FormatGUID = (%q, %v)", formatted, err)
	}
	if _, err := syntax.DecodeGUID(raw[:15]); !errors.Is(err, syntax.ErrMalformed) {
		t.Fatalf("short GUID err = %v, want ErrMalformed", err)
	}
}

func TestFlagDecoders(t *testing.T) {
	t.Parallel()

	uac := syntax.DecodeUserAccountControl(syntax.UACNormalAccount | syntax.UACDontExpirePasswd | syntax.UACAccountDisable)
	wantUAC := []string{"ACCOUNTDISABLE", "NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"}
	if !reflect.DeepEqual(uac, wantUAC) {
		t.Fatalf("DecodeUserAccountControl = %v, want %v", uac, wantUAC)
	}

	gt := syntax.DecodeGroupType(syntax.GroupTypeAccountGlobal | syntax.GroupTypeSecurityEnabled)
	if !reflect.DeepEqual(gt, []string{"ACCOUNT_GROUP", "SECURITY_ENABLED"}) {
		t.Fatalf("DecodeGroupType = %v", gt)
	}

	it := syntax.DecodeInstanceType(syntax.InstanceTypeIsNCHead | syntax.InstanceTypeWrite)
	if !reflect.DeepEqual(it, []string{"IS_NC_HEAD", "WRITE"}) {
		t.Fatalf("DecodeInstanceType = %v", it)
	}

	enc := syntax.DecodeSupportedEncryptionTypes(syntax.EncTypeAES128CTSHMACSHA1 | syntax.EncTypeAES256CTSHMACSHA1)
	if !reflect.DeepEqual(enc, []string{"AES128_CTS_HMAC_SHA1_96", "AES256_CTS_HMAC_SHA1_96"}) {
		t.Fatalf("DecodeSupportedEncryptionTypes = %v", enc)
	}

	sf := syntax.DecodeSystemFlags(syntax.SystemFlagCRNTDSNC | syntax.SystemFlagDisallowDelete)
	if !reflect.DeepEqual(sf, []string{"CR_NTDS_NC", "DISALLOW_DELETE"}) {
		t.Fatalf("DecodeSystemFlags = %v", sf)
	}

	if got := syntax.DecodeSAMAccountType(syntax.SAMUserObject); got != "SAM_USER_OBJECT" {
		t.Fatalf("DecodeSAMAccountType(user) = %q", got)
	}
	if got := syntax.DecodeSAMAccountType(0xdeadbeef); got != "0xdeadbeef" {
		t.Fatalf("DecodeSAMAccountType(unknown) = %q", got)
	}
}

func TestEncodeUnicodePwd(t *testing.T) {
	t.Parallel()

	// Include ASCII, BMP non-ASCII (ü), and non-BMP surrogate pair (🔑 U+1F511).
	pw := []byte("P@sswörd🔑!")
	encoded, err := syntax.EncodeUnicodePwd(pw)
	if err != nil {
		t.Fatalf("EncodeUnicodePwd: %v", err)
	}
	if len(encoded)%2 != 0 {
		t.Fatalf("UTF-16LE byte length %d is odd", len(encoded))
	}
	units := make([]uint16, len(encoded)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(encoded[i*2:])
	}
	decoded := string(utf16.Decode(units))
	want := `"` + string(pw) + `"`
	if decoded != want {
		t.Fatalf("decoded UTF-16LE = %q, want %q", decoded, want)
	}

	for _, bad := range [][]byte{nil, {}, {0xff, 0xfe}, {'a', 0x00, 'b'}} {
		if _, err := syntax.EncodeUnicodePwd(bad); !errors.Is(err, syntax.ErrMalformed) {
			t.Fatalf("EncodeUnicodePwd(%x) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestGeneratePassword(t *testing.T) {
	t.Parallel()

	pw, err := syntax.GeneratePassword(20)
	if err != nil || len(pw) != 20 {
		t.Fatalf("GeneratePassword(20) = (%d bytes, %v)", len(pw), err)
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, b := range pw {
		switch {
		case b >= 'A' && b <= 'Z':
			hasUpper = true
		case b >= 'a' && b <= 'z':
			hasLower = true
		case b >= '0' && b <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit || !hasSymbol {
		t.Fatalf("generated password missing character class: %q", string(pw))
	}
	for _, badLen := range []int{0, 11, 129} {
		if _, err := syntax.GeneratePassword(badLen); !errors.Is(err, syntax.ErrMalformed) {
			t.Fatalf("GeneratePassword(%d) err = %v, want ErrMalformed", badLen, err)
		}
	}
}

func TestParseUserAccountControl(t *testing.T) {
	t.Parallel()

	uac, err := syntax.ParseUserAccountControl("66050") // NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD | ACCOUNTDISABLE
	if err != nil {
		t.Fatalf("ParseUserAccountControl(66050): %v", err)
	}
	if !uac.Disabled() || uac.Enabled() || !uac.Has(syntax.UACNormalAccount) || !uac.Has(syntax.UACDontExpirePasswd) {
		t.Fatalf("unexpected uac state: %d", uac)
	}
	enabled := uac.WithEnabled(true)
	if !enabled.Enabled() || enabled.Disabled() || uint32(enabled) != 66048 {
		t.Fatalf("WithEnabled(true) = %d, want 66048", enabled)
	}
	if disabled := enabled.WithEnabled(false); uint32(disabled) != 66050 {
		t.Fatalf("WithEnabled(false) = %d, want 66050", disabled)
	}
	wantFlags := []string{"ACCOUNTDISABLE", "NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"}
	if !reflect.DeepEqual(uac.Flags(), wantFlags) {
		t.Fatalf("Flags() = %v, want %v", uac.Flags(), wantFlags)
	}
	for _, bad := range []string{"", "-1", "abc", "4294967296"} {
		if _, err := syntax.ParseUserAccountControl(bad); !errors.Is(err, syntax.ErrMalformed) {
			t.Fatalf("ParseUserAccountControl(%q) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestFormatExpiryDateGeneralizedAgeAndIsLockedOut(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	if label, expired, never := syntax.FormatExpiryDate("0", now); label != "never" || expired || !never {
		t.Fatalf("FormatExpiryDate(0) = (%q, %v, %v)", label, expired, never)
	}
	past := syntax.FormatFileTime(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	if label, expired, never := syntax.FormatExpiryDate(past, now); label != "2025-01-01 (1y 11mo ago)" || !expired || never {
		t.Fatalf("FormatExpiryDate(past) = (%q, %v, %v)", label, expired, never)
	}
	if label, expired, never := syntax.FormatExpiryDate("not-a-number", now); label != "not-a-number" || expired || never {
		t.Fatalf("FormatExpiryDate(bad) = (%q, %v, %v)", label, expired, never)
	}
	if got := syntax.FormatGeneralizedTimeWithAge("20250101000000.0Z", now); got != "2025-01-01 (1y 11mo ago)" {
		t.Fatalf("FormatGeneralizedTimeWithAge(gen) = %q", got)
	}
	if got := syntax.FormatGeneralizedTimeWithAge("2026-11-20T19:00:00Z", now); got != "2026-11-20 (13d ago)" {
		t.Fatalf("FormatGeneralizedTimeWithAge(rfc3339) = %q", got)
	}
	if got := syntax.FormatGeneralizedTimeWithAge("bad", now); got != "bad" {
		t.Fatalf("FormatGeneralizedTimeWithAge(bad) = %q", got)
	}
	if syntax.IsLockedOut("") || syntax.IsLockedOut("0") || syntax.IsLockedOut(" 0 ") || !syntax.IsLockedOut("133801632000000000") {
		t.Fatal("IsLockedOut returned unexpected result")
	}
}
