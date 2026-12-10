package secdesc_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

func buildTestSID(authority uint64, subs ...uint32) []byte {
	out := make([]byte, 8+4*len(subs))
	out[0] = 1
	out[1] = uint8(len(subs)) //nolint:gosec // Test fixture subauthority count is bounded.
	for i := 5; i >= 0; i-- {
		out[2+i] = byte(authority & 0xff)
		authority >>= 8
	}
	for i, sub := range subs {
		binary.LittleEndian.PutUint32(out[8+4*i:12+4*i], sub)
	}
	return out
}

func buildTestACE(aceType, aceFlags uint8, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = aceType
	out[1] = aceFlags
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(out))) //nolint:gosec // Test fixture length is bounded.
	copy(out[4:], body)
	return out
}

func buildTestACL(rev uint8, aces ...[]byte) []byte {
	total := 8
	for _, ace := range aces {
		total += len(ace)
	}
	out := make([]byte, total)
	out[0] = rev
	binary.LittleEndian.PutUint16(out[2:4], uint16(total))
	binary.LittleEndian.PutUint16(out[4:6], uint16(len(aces))) //nolint:gosec // Test fixture ACE count is bounded.
	pos := 8
	for _, ace := range aces {
		copy(out[pos:], ace)
		pos += len(ace)
	}
	return out
}

func TestDecodeFullSelfRelativeSecurityDescriptor(t *testing.T) {
	t.Parallel()

	ownerSID := buildTestSID(5, 21, 100, 200, 300, 512) // Domain Admins
	groupSID := buildTestSID(5, 21, 100, 200, 300, 513) // Domain Users
	systemSID := buildTestSID(5, 18)                    // SYSTEM
	everyoneSID := buildTestSID(1, 0)                   // Everyone

	// Standard ACCESS_ALLOWED ACE
	var stdBody bytes.Buffer
	_ = binary.Write(&stdBody, binary.LittleEndian, uint32(0x000f01ff))
	stdBody.Write(systemSID)
	stdACE := buildTestACE(secdesc.ACETypeAccessAllowed, secdesc.ACEFlagContainerInherit, stdBody.Bytes())

	// Object ACCESS_ALLOWED_OBJECT ACE with both ObjectType and InheritedObjectType GUIDs
	// GUID: 00299570-246d-11d0-a768-00aa006e0529 (User-Force-Change-Password)
	objGUID := secdesc.GUID{0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29}
	inhGUID := secdesc.GUID{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x11, 0x22}
	var objBody bytes.Buffer
	_ = binary.Write(&objBody, binary.LittleEndian, uint32(0x00000100))
	_ = binary.Write(&objBody, binary.LittleEndian, secdesc.ObjectACEObjectTypePresent|secdesc.ObjectACEInheritedObjectTypePresent)
	objBody.Write(objGUID[:])
	objBody.Write(inhGUID[:])
	objBody.Write(ownerSID)
	objACE := buildTestACE(secdesc.ACETypeAccessAllowedObject, secdesc.ACEFlagInherited, objBody.Bytes())

	// Callback ACE with application data
	var cbBody bytes.Buffer
	_ = binary.Write(&cbBody, binary.LittleEndian, uint32(0x00000001))
	cbBody.Write(everyoneSID)
	cbBody.Write([]byte{0x61, 0x72, 0x74, 0x78})
	cbACE := buildTestACE(secdesc.ACETypeAccessAllowedCallback, 0, cbBody.Bytes())

	dacl := buildTestACL(4, stdACE, objACE, cbACE)

	// SACL with one SYSTEM_AUDIT ACE
	var auditBody bytes.Buffer
	_ = binary.Write(&auditBody, binary.LittleEndian, uint32(0x00020000))
	auditBody.Write(everyoneSID)
	sacl := buildTestACL(2, buildTestACE(secdesc.ACETypeSystemAudit, secdesc.ACEFlagFailedAccess, auditBody.Bytes()))

	// Assemble self-relative security descriptor
	offsetSACL := uint32(20)
	offsetDACL := offsetSACL + uint32(len(sacl))       //nolint:gosec // Test fixture length is bounded.
	offsetOwner := offsetDACL + uint32(len(dacl))      //nolint:gosec // Test fixture length is bounded.
	offsetGroup := offsetOwner + uint32(len(ownerSID)) //nolint:gosec // Test fixture length is bounded.

	var raw bytes.Buffer
	raw.WriteByte(1) // revision
	raw.WriteByte(0) // sbz1
	control := secdesc.ControlSelfRelative | secdesc.ControlDACLPresent | secdesc.ControlSACLPresent | secdesc.ControlDACLProtected
	_ = binary.Write(&raw, binary.LittleEndian, control)
	_ = binary.Write(&raw, binary.LittleEndian, offsetOwner)
	_ = binary.Write(&raw, binary.LittleEndian, offsetGroup)
	_ = binary.Write(&raw, binary.LittleEndian, offsetSACL)
	_ = binary.Write(&raw, binary.LittleEndian, offsetDACL)
	raw.Write(sacl)
	raw.Write(dacl)
	raw.Write(ownerSID)
	raw.Write(groupSID)

	sd, err := secdesc.Decode(raw.Bytes())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if sd.Revision != 1 || sd.Control != control {
		t.Fatalf("unexpected header: rev=%d control=0x%04x", sd.Revision, sd.Control)
	}
	if sd.Owner == nil || sd.Owner.String() != "S-1-5-21-100-200-300-512" {
		t.Fatalf("unexpected Owner: %v", sd.Owner)
	}
	if sd.Group == nil || sd.Group.String() != "S-1-5-21-100-200-300-513" {
		t.Fatalf("unexpected Group: %v", sd.Group)
	}
	if sd.SACL == nil || len(sd.SACL.ACEs) != 1 || sd.SACL.ACEs[0].SID.String() != "S-1-1-0" {
		t.Fatalf("unexpected SACL: %+v", sd.SACL)
	}
	if sd.DACL == nil || len(sd.DACL.ACEs) != 3 {
		t.Fatalf("unexpected DACL: %+v", sd.DACL)
	}
	if sd.DACL.ACEs[0].SID.String() != "S-1-5-18" || sd.DACL.ACEs[0].AccessMask != 0x000f01ff {
		t.Fatalf("unexpected standard ACE: %+v", sd.DACL.ACEs[0])
	}
	ace1 := sd.DACL.ACEs[1]
	if !ace1.HasObjectFields || ace1.ObjectType == nil || ace1.ObjectType.String() != "00299570-246d-11d0-a768-00aa006e0529" {
		t.Fatalf("unexpected object ACE: %+v", ace1)
	}
	if ace1.InheritedObjectType == nil || ace1.InheritedObjectType.String() != "ddccbbaa-2211-4433-5566-778899001122" {
		t.Fatalf("unexpected inherited GUID: %+v", ace1.InheritedObjectType)
	}
	ace2 := sd.DACL.ACEs[2]
	if !bytes.Equal(ace2.ApplicationData, []byte{0x61, 0x72, 0x74, 0x78}) {
		t.Fatalf("unexpected callback app data: %x", ace2.ApplicationData)
	}
}

func TestDecodeRejectsMalformedDescriptors(t *testing.T) {
	t.Parallel()

	notSelfRelative := make([]byte, 20)
	notSelfRelative[0] = 1

	badRevision := make([]byte, 20)
	badRevision[0] = 2
	binary.LittleEndian.PutUint16(badRevision[2:4], secdesc.ControlSelfRelative)

	badOffset := make([]byte, 20)
	badOffset[0] = 1
	binary.LittleEndian.PutUint16(badOffset[2:4], secdesc.ControlSelfRelative)
	binary.LittleEndian.PutUint32(badOffset[4:8], 999)

	// Crafted ACL claiming 65535 ACEs in an 8-byte ACL must be rejected before allocating.
	aceFlood := make([]byte, 28)
	aceFlood[0] = 1
	binary.LittleEndian.PutUint16(aceFlood[2:4], secdesc.ControlSelfRelative|secdesc.ControlDACLPresent)
	binary.LittleEndian.PutUint32(aceFlood[16:20], 20) // offsetDACL
	aceFlood[20] = 2                                   // ACL revision
	binary.LittleEndian.PutUint16(aceFlood[22:24], 8)  // aclSize = header only
	binary.LittleEndian.PutUint16(aceFlood[24:26], 0xffff)

	for _, bad := range [][]byte{nil, make([]byte, 19), notSelfRelative, badRevision, badOffset, aceFlood} {
		if _, err := secdesc.Decode(bad); !errors.Is(err, secdesc.ErrMalformed) {
			t.Fatalf("Decode(%x) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestDecodeNullDACLAndUnknownACEType(t *testing.T) {
	t.Parallel()

	// NULL DACL: ControlDACLPresent set with offsetDACL == 0.
	nullDACL := make([]byte, 20)
	nullDACL[0] = 1
	binary.LittleEndian.PutUint16(nullDACL[2:4], secdesc.ControlSelfRelative|secdesc.ControlDACLPresent)
	sd, err := secdesc.Decode(nullDACL)
	if err != nil {
		t.Fatalf("Decode(NULL DACL): %v", err)
	}
	if sd.Control&secdesc.ControlDACLPresent == 0 || sd.DACL != nil {
		t.Fatalf("unexpected NULL DACL result: control=0x%04x dacl=%+v", sd.Control, sd.DACL)
	}

	// Unknown ACE type preserves RawBody.
	unknownACE := buildTestACE(0xfe, 0x03, []byte{0xde, 0xad, 0xbe, 0xef})
	dacl := buildTestACL(2, unknownACE)
	raw := make([]byte, 20+len(dacl))
	raw[0] = 1
	binary.LittleEndian.PutUint16(raw[2:4], secdesc.ControlSelfRelative|secdesc.ControlDACLPresent)
	binary.LittleEndian.PutUint32(raw[16:20], 20)
	copy(raw[20:], dacl)

	sd, err = secdesc.Decode(raw)
	if err != nil {
		t.Fatalf("Decode(unknown ACE): %v", err)
	}
	if sd.DACL == nil || len(sd.DACL.ACEs) != 1 || sd.DACL.ACEs[0].Type != 0xfe ||
		!bytes.Equal(sd.DACL.ACEs[0].RawBody, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("unexpected unknown ACE decode: %+v", sd.DACL)
	}
}

func FuzzDecode(f *testing.F) {
	minimal := make([]byte, 20)
	minimal[0] = 1
	binary.LittleEndian.PutUint16(minimal[2:4], secdesc.ControlSelfRelative)
	f.Add(minimal)
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = secdesc.Decode(data)
	})
}
