package secdesc_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestParseAndEncodeSIDRoundTrip(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"S-1-0-0",
		"S-1-1-0",
		"S-1-5-18",
		"S-1-5-32-544",
		"S-1-5-21-3623811015-3361044348-30300820-1013",
		"S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14",
	} {
		sid, err := secdesc.ParseSID(text)
		if err != nil {
			t.Fatalf("ParseSID(%q): %v", text, err)
		}
		if sid.String() != text {
			t.Fatalf("SID.String() = %q, want %q", sid.String(), text)
		}
		wire, err := secdesc.EncodeSID(sid)
		if err != nil {
			t.Fatalf("EncodeSID(%q): %v", text, err)
		}
		decoded, consumed, err := secdesc.DecodeSID(wire)
		if err != nil || consumed != len(wire) || !reflect.DeepEqual(decoded, sid) {
			t.Fatalf("DecodeSID(%q) = (%+v, %d, %v), want %+v", text, decoded, consumed, err, sid)
		}
	}

	// Hex authority form per MS-DTYP (e.g. > 32-bit authority)
	hexSID, err := secdesc.ParseSID("S-1-0x010203040506-1")
	if err != nil || hexSID.String() != "S-1-1108152157446-1" {
		t.Fatalf("hex authority ParseSID = %v, %v", hexSID, err)
	}

	for _, bad := range []string{
		"",
		"S-2-5-18",
		"X-1-5-18",
		"S-1",
		"S-1-5-abc",
		"S-1-0x1000000000000-1", // > 48-bit authority
		"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", // 16 subauthorities (> 15)
	} {
		if _, err := secdesc.ParseSID(bad); !errors.Is(err, secdesc.ErrMalformed) {
			t.Fatalf("ParseSID(%q) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestParseGUIDRoundTrip(t *testing.T) {
	t.Parallel()

	const want = "00299570-246d-11d0-a768-00aa006e0529"
	for _, input := range []string{want, "{" + want + "}", "00299570-246D-11D0-A768-00AA006E0529"} {
		g, err := secdesc.ParseGUID(input)
		if err != nil {
			t.Fatalf("ParseGUID(%q): %v", input, err)
		}
		if g.String() != want {
			t.Fatalf("ParseGUID(%q).String() = %q, want %q", input, g.String(), want)
		}
		// Verify Windows mixed-endian first 4 bytes (Data1 = 0x00299570 LE).
		if !bytes.Equal(g[:4], []byte{0x70, 0x95, 0x29, 0x00}) {
			t.Fatalf("mixed-endian Data1 = %x, want 70952900", g[:4])
		}
	}

	for _, bad := range []string{
		"",
		"not-a-guid",
		"00299570246d11d0a76800aa006e0529",
		"zzzzzzzz-246d-11d0-a768-00aa006e0529",
		"{" + want,
		want + "}",
	} {
		if _, err := secdesc.ParseGUID(bad); !errors.Is(err, secdesc.ErrMalformed) {
			t.Fatalf("ParseGUID(%q) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestEncodeAndDecodeSecurityDescriptorRoundTrip(t *testing.T) {
	t.Parallel()

	owner, err := secdesc.ParseSID("S-1-5-21-100-200-300-512")
	if err != nil {
		t.Fatal(err)
	}
	group, err := secdesc.ParseSID("S-1-5-21-100-200-300-513")
	if err != nil {
		t.Fatal(err)
	}
	system, err := secdesc.ParseSID("S-1-5-18")
	if err != nil {
		t.Fatal(err)
	}
	everyone, err := secdesc.ParseSID("S-1-1-0")
	if err != nil {
		t.Fatal(err)
	}
	objGUID, err := secdesc.ParseGUID("00299570-246d-11d0-a768-00aa006e0529")
	if err != nil {
		t.Fatal(err)
	}
	inhGUID, err := secdesc.ParseGUID("bf967aba-0de6-11d0-a285-00aa003049e2")
	if err != nil {
		t.Fatal(err)
	}

	sd := secdesc.SecurityDescriptor{
		Control: secdesc.ControlDACLProtected | secdesc.ControlSACLAutoInherited,
		Owner:   &owner,
		Group:   &group,
		SACL: &secdesc.ACL{
			ACEs: []secdesc.ACE{
				{
					Type:       secdesc.ACETypeSystemAudit,
					Flags:      secdesc.ACEFlagFailedAccess,
					AccessMask: 0x00020000,
					SID:        everyone,
				},
			},
		},
		DACL: &secdesc.ACL{
			ACEs: []secdesc.ACE{
				{
					Type:       secdesc.ACETypeAccessAllowed,
					Flags:      secdesc.ACEFlagContainerInherit,
					AccessMask: 0x000f01ff,
					SID:        system,
				},
				{
					Type:                secdesc.ACETypeAccessAllowedObject,
					Flags:               secdesc.ACEFlagInherited,
					AccessMask:          0x00000100,
					ObjectType:          &objGUID,
					InheritedObjectType: &inhGUID,
					SID:                 owner,
				},
				{
					Type:            secdesc.ACETypeAccessAllowedCallback,
					AccessMask:      0x00000001,
					SID:             everyone,
					ApplicationData: []byte{0x61, 0x72, 0x74, 0x78},
				},
			},
		},
	}

	wire, err := secdesc.Encode(sd)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := secdesc.Decode(wire)
	if err != nil {
		t.Fatalf("Decode(Encode): %v", err)
	}

	wantControl := sd.Control | secdesc.ControlSelfRelative | secdesc.ControlDACLPresent | secdesc.ControlSACLPresent
	if got.Revision != 1 || got.Control != wantControl {
		t.Fatalf("header = (rev=%d, ctrl=0x%04x), want (1, 0x%04x)", got.Revision, got.Control, wantControl)
	}
	if !reflect.DeepEqual(got.Owner, sd.Owner) || !reflect.DeepEqual(got.Group, sd.Group) {
		t.Fatalf("owner/group mismatch: got=(%v, %v)", got.Owner, got.Group)
	}
	if got.SACL == nil || got.SACL.Revision != 2 || len(got.SACL.ACEs) != 1 {
		t.Fatalf("unexpected SACL: %+v", got.SACL)
	}
	if got.DACL == nil || got.DACL.Revision != 4 || len(got.DACL.ACEs) != 3 {
		t.Fatalf("unexpected DACL: %+v", got.DACL)
	}
	if got.DACL.ACEs[1].ObjectType == nil || got.DACL.ACEs[1].ObjectType.String() != objGUID.String() {
		t.Fatalf("object ACE ObjectType mismatch: %+v", got.DACL.ACEs[1])
	}
	if got.DACL.ACEs[1].InheritedObjectType == nil || got.DACL.ACEs[1].InheritedObjectType.String() != inhGUID.String() {
		t.Fatalf("object ACE InheritedObjectType mismatch: %+v", got.DACL.ACEs[1])
	}
	if !bytes.Equal(got.DACL.ACEs[2].ApplicationData, []byte{0x61, 0x72, 0x74, 0x78}) {
		t.Fatalf("callback app data mismatch: %x", got.DACL.ACEs[2].ApplicationData)
	}

	// Re-encoding the decoded descriptor must be byte-identical.
	wire2, err := secdesc.Encode(got)
	if err != nil || !bytes.Equal(wire, wire2) {
		t.Fatalf("second Encode differed: err=%v len1=%d len2=%d", err, len(wire), len(wire2))
	}
}

func TestEncodeEmptyAndNullDACL(t *testing.T) {
	t.Parallel()

	// Empty DACL (denies everyone) vs NULL DACL (allows everyone).
	emptyWire, err := secdesc.Encode(secdesc.SecurityDescriptor{DACL: &secdesc.ACL{}})
	if err != nil {
		t.Fatalf("Encode empty DACL: %v", err)
	}
	emptySD, err := secdesc.Decode(emptyWire)
	if err != nil || emptySD.DACL == nil || len(emptySD.DACL.ACEs) != 0 || emptySD.Control&secdesc.ControlDACLPresent == 0 {
		t.Fatalf("empty DACL round-trip failed: %+v, %v", emptySD, err)
	}

	nullWire, err := secdesc.Encode(secdesc.SecurityDescriptor{Control: secdesc.ControlDACLPresent})
	if err != nil {
		t.Fatalf("Encode NULL DACL: %v", err)
	}
	nullSD, err := secdesc.Decode(nullWire)
	if err != nil || nullSD.DACL != nil || nullSD.Control&secdesc.ControlDACLPresent == 0 {
		t.Fatalf("NULL DACL round-trip failed: %+v, %v", nullSD, err)
	}

	// Invalid revision rejected.
	if _, err := secdesc.Encode(secdesc.SecurityDescriptor{Revision: 2}); !errors.Is(err, secdesc.ErrMalformed) {
		t.Fatalf("bad revision err = %v, want ErrMalformed", err)
	}
}
