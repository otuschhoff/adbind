package syntax_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/adbind/ad/syntax"
)

func TestDecodeLogonHours(t *testing.T) {
	t.Parallel()

	if got, err := syntax.DecodeLogonHours(make([]byte, 21)); err != nil || got != "no hours permitted" {
		t.Fatalf("all-zero = (%q, %v)", got, err)
	}
	if got, err := syntax.DecodeLogonHours(bytes.Repeat([]byte{0xff}, 21)); err != nil || got != "all hours (24x7 UTC)" {
		t.Fatalf("all-ones = (%q, %v)", got, err)
	}

	// Monday (day 1) hours 08:00-17:00 and Saturday (day 6) 22:00-24:00.
	bitmap := make([]byte, 21)
	for h := 8; h < 17; h++ {
		bit := 1*24 + h
		bitmap[bit/8] |= 1 << (bit % 8)
	}
	for h := 22; h < 24; h++ {
		bit := 6*24 + h
		bitmap[bit/8] |= 1 << (bit % 8)
	}
	got, err := syntax.DecodeLogonHours(bitmap)
	want := "Mon 08:00-17:00, Sat 22:00-24:00 UTC"
	if err != nil || got != want {
		t.Fatalf("DecodeLogonHours = (%q, %v), want %q", got, err, want)
	}

	if _, err := syntax.DecodeLogonHours(make([]byte, 20)); !errors.Is(err, syntax.ErrMalformed) {
		t.Fatalf("short logonHours err = %v, want ErrMalformed", err)
	}
}

func TestDecodeBinaryFileTime(t *testing.T) {
	t.Parallel()

	// 2025-01-01T00:00:00Z = 133801632000000000
	const ticks uint64 = 133801632000000000
	want := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	be := make([]byte, 8)
	binary.BigEndian.PutUint64(be, ticks)
	gotBE, never, err := syntax.DecodeBinaryFileTime(be)
	if err != nil || never || !gotBE.Equal(want) {
		t.Fatalf("big-endian = (%v, %v, %v), want %v", gotBE, never, err, want)
	}

	le := make([]byte, 8)
	binary.LittleEndian.PutUint64(le, ticks)
	gotLE, never, err := syntax.DecodeBinaryFileTime(le)
	if err != nil || never || !gotLE.Equal(want) {
		t.Fatalf("little-endian = (%v, %v, %v), want %v", gotLE, never, err, want)
	}

	if _, never, err := syntax.DecodeBinaryFileTime(make([]byte, 8)); err != nil || !never {
		t.Fatalf("zero binary FILETIME = (never=%v, err=%v)", never, err)
	}
	if _, _, err := syntax.DecodeBinaryFileTime(make([]byte, 7)); !errors.Is(err, syntax.ErrMalformed) {
		t.Fatalf("short binary FILETIME err = %v, want ErrMalformed", err)
	}
}

func TestFormatAttributeValue(t *testing.T) {
	t.Parallel()

	sid, _ := secdesc.ParseSID("S-1-5-21-100-200-300-512")
	sidWire, _ := secdesc.EncodeSID(sid)
	guidWire := []byte{0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29}

	for _, tc := range []struct {
		attr     string
		raw      []byte
		contains string
	}{
		{"userAccountControl", []byte("514"), "ACCOUNTDISABLE"},
		{"groupType", []byte("-2147483646"), "SECURITY_ENABLED"},
		{"instanceType", []byte("4"), "WRITE"},
		{"systemFlags", []byte("-2147483648"), "DISALLOW_DELETE"},
		{"msDS-SupportedEncryptionTypes", []byte("24"), "AES256_CTS_HMAC_SHA1_96"},
		{"sAMAccountType", []byte("805306368"), "SAM_USER_OBJECT"},
		{"objectGUID", guidWire, "00299570-246d-11d0-a768-00aa006e0529"},
		{"objectSid", sidWire, "S-1-5-21-100-200-300-512"},
		{"logonHours", bytes.Repeat([]byte{0xff}, 21), "all hours"},
		{"accountExpires", []byte("9223372036854775807"), "never"},
		{"lastLogonTimestamp", []byte("133801632000000000"), "2025-01-01T00:00:00Z"},
		{"whenCreated", []byte("20261210091530.0Z"), "2026-12-10T09:15:30Z"},
		{"maxPwdAge", []byte("-36288000000000"), "1008h0m0s"},
	} {
		got, ok := syntax.FormatAttributeValue(tc.attr, tc.raw)
		if !ok || !strings.Contains(got, tc.contains) {
			t.Errorf("FormatAttributeValue(%q) = (%q, %v), want substring %q", tc.attr, got, ok, tc.contains)
		}
	}

	if _, ok := syntax.FormatAttributeValue("description", []byte("hello")); ok {
		t.Fatal("unknown attribute unexpectedly formatted")
	}
}
