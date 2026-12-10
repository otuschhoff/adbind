package secdesc_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestFormatAccessMaskAndGUIDHelpers(t *testing.T) {
	t.Parallel()

	got := secdesc.FormatAccessMask(secdesc.RightReadProperty | secdesc.RightWriteProperty | secdesc.RightExtendedRight | secdesc.RightWriteDAC | secdesc.RightGenericAll)
	want := []string{"READ_PROPERTY", "WRITE_PROPERTY", "EXTENDED_RIGHT", "WRITE_DAC", "GENERIC_ALL"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FormatAccessMask = %v, want %v", got, want)
	}
	if empty := secdesc.FormatAccessMask(0); len(empty) != 0 {
		t.Fatalf("FormatAccessMask(0) = %v, want empty", empty)
	}

	raw := []byte{0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29}
	g, err := secdesc.DecodeGUID(raw)
	if err != nil {
		t.Fatalf("DecodeGUID: %v", err)
	}
	if !bytes.Equal(g.Bytes(), raw) {
		t.Fatalf("GUID.Bytes() = %x, want %x", g.Bytes(), raw)
	}
	if _, err := secdesc.DecodeGUID(raw[:8]); !errors.Is(err, secdesc.ErrMalformed) {
		t.Fatalf("short DecodeGUID err = %v, want ErrMalformed", err)
	}
}

func TestSortCanonicalDACL(t *testing.T) {
	t.Parallel()

	if sorted := secdesc.SortCanonicalDACL(nil); sorted != nil {
		t.Fatalf("SortCanonicalDACL(nil) = %v, want nil", sorted)
	}

	sid1, _ := secdesc.ParseSID("S-1-5-18")
	sid2, _ := secdesc.ParseSID("S-1-5-32-544")

	// Intentionally scrambled input with multiple items per bucket to verify stability.
	input := []secdesc.ACE{
		{Type: secdesc.ACETypeAccessAllowed, Flags: secdesc.ACEFlagInherited, AccessMask: 1, SID: sid1},
		{Type: secdesc.ACETypeAccessAllowed, Flags: 0, AccessMask: 2, SID: sid1},
		{Type: secdesc.ACETypeAccessDeniedObject, Flags: secdesc.ACEFlagInherited, AccessMask: 3, SID: sid2},
		{Type: secdesc.ACETypeAccessDenied, Flags: 0, AccessMask: 4, SID: sid1},
		{Type: secdesc.ACETypeAccessAllowedObject, Flags: 0, AccessMask: 5, SID: sid2},
		{Type: secdesc.ACETypeAccessDeniedObject, Flags: 0, AccessMask: 6, SID: sid2},
		{Type: secdesc.ACETypeAccessAllowed, Flags: secdesc.ACEFlagInherited, AccessMask: 7, SID: sid2},
		{Type: secdesc.ACETypeAccessDenied, Flags: secdesc.ACEFlagInherited, AccessMask: 8, SID: sid1},
	}

	sorted := secdesc.SortCanonicalDACL(input)
	// Expected order of AccessMask:
	// Explicit deny: 4, 6
	// Explicit allow: 2, 5
	// Inherited deny: 3, 8
	// Inherited allow: 1, 7
	var gotMasks []uint32
	for _, ace := range sorted {
		gotMasks = append(gotMasks, ace.AccessMask)
	}
	wantMasks := []uint32{4, 6, 2, 5, 3, 8, 1, 7}
	if !reflect.DeepEqual(gotMasks, wantMasks) {
		t.Fatalf("SortCanonicalDACL masks = %v, want %v", gotMasks, wantMasks)
	}

	// Mutating sorted output must not affect input.
	if len(sorted) == 0 {
		t.Fatal("expected non-empty sorted DACL")
	}
	sorted[0].SID.SubAuthorities[0] = 9999
	if input[3].SID.SubAuthorities[0] == 9999 {
		t.Fatal("SortCanonicalDACL aliased input SID slice")
	}
}
