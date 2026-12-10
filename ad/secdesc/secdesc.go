// Package secdesc decodes Windows [MS-DTYP] self-relative binary
// nTSecurityDescriptor values (Owner/Group SIDs, Control flags, DACL/SACL, and
// standard/object ACEs) without external dependencies.
package secdesc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

// Security descriptor control flags ([MS-DTYP] §2.4.6).
const (
	ControlOwnerDefaulted     uint16 = 0x0001
	ControlGroupDefaulted     uint16 = 0x0002
	ControlDACLPresent        uint16 = 0x0004
	ControlDACLDefaulted      uint16 = 0x0008
	ControlSACLPresent        uint16 = 0x0010
	ControlSACLDefaulted      uint16 = 0x0020
	ControlDACLAutoInheritReq uint16 = 0x0100
	ControlSACLAutoInheritReq uint16 = 0x0200
	ControlDACLAutoInherited  uint16 = 0x0400
	ControlSACLAutoInherited  uint16 = 0x0800
	ControlDACLProtected      uint16 = 0x1000
	ControlSACLProtected      uint16 = 0x2000
	ControlSelfRelative       uint16 = 0x8000
)

// ACE type constants ([MS-DTYP] §2.4.4.1).
const (
	ACETypeAccessAllowed               uint8 = 0x00
	ACETypeAccessDenied                uint8 = 0x01
	ACETypeSystemAudit                 uint8 = 0x02
	ACETypeSystemAlarm                 uint8 = 0x03
	ACETypeAccessAllowedObject         uint8 = 0x05
	ACETypeAccessDeniedObject          uint8 = 0x06
	ACETypeSystemAuditObject           uint8 = 0x07
	ACETypeSystemAlarmObject           uint8 = 0x08
	ACETypeAccessAllowedCallback       uint8 = 0x09
	ACETypeAccessDeniedCallback        uint8 = 0x0A
	ACETypeAccessAllowedCallbackObject uint8 = 0x0B
	ACETypeAccessDeniedCallbackObject  uint8 = 0x0C
	ACETypeSystemAuditCallback         uint8 = 0x0D
	ACETypeSystemAuditCallbackObject   uint8 = 0x0F
	ACETypeSystemMandatoryLabel        uint8 = 0x11
)

// ACE inheritance and audit flags ([MS-DTYP] §2.4.4.1).
const (
	ACEFlagObjectInherit      uint8 = 0x01
	ACEFlagContainerInherit   uint8 = 0x02
	ACEFlagNoPropagateInherit uint8 = 0x04
	ACEFlagInheritOnly        uint8 = 0x08
	ACEFlagInherited          uint8 = 0x10
	ACEFlagSuccessfulAccess   uint8 = 0x40
	ACEFlagFailedAccess       uint8 = 0x80
)

// Object ACE presence flags ([MS-DTYP] §2.4.4.3).
const (
	ObjectACEObjectTypePresent          uint32 = 0x00000001
	ObjectACEInheritedObjectTypePresent uint32 = 0x00000002
)

const (
	sdHeaderSize    = 20
	sdRevision      = 1
	sidMinSize      = 8
	sidRevision     = 1
	sidMaxSubAuth   = 15
	sidSubAuthSize  = 4
	aclHeaderSize   = 8
	aceHeaderSize   = 4
	accessMaskSize  = 4
	objectFlagsSize = 4
	guidByteLen     = 16
	aclRevisionStd  = 2
	aclRevisionDS   = 4
	bitsPerByte     = 8
	decimalBase     = 10
)

// ErrMalformed indicates an invalid, truncated, or non-self-relative security
// descriptor payload.
var ErrMalformed = errors.New("malformed security descriptor")

// SID represents a Windows Security Identifier ([MS-DTYP] §2.4.2.2).
type SID struct {
	Revision            uint8
	IdentifierAuthority [6]byte
	SubAuthorities      []uint32
}

// String formats s in standard S-1-... notation.
func (s SID) String() string {
	var auth uint64
	for _, b := range s.IdentifierAuthority {
		auth = (auth << bitsPerByte) | uint64(b)
	}
	var stack [96]byte
	buf := append(stack[:0], 'S', '-')
	buf = strconv.AppendUint(buf, uint64(s.Revision), decimalBase)
	buf = append(buf, '-')
	buf = strconv.AppendUint(buf, auth, decimalBase)
	for _, sub := range s.SubAuthorities {
		buf = append(buf, '-')
		buf = strconv.AppendUint(buf, uint64(sub), decimalBase)
	}
	return string(buf)
}

// GUID is a 16-byte Windows mixed-endian GUID ([MS-DTYP] §2.3.4.2).
type GUID [guidByteLen]byte

// String formats g in canonical lowercase hyphenated UUID notation.
func (g GUID) String() string {
	const hexDigits = "0123456789abcdef"
	// Mixed-endian byte order for MS-DTYP UUID formatting:
	// Data1 (LE 4), Data2 (LE 2), Data3 (LE 2), Data4 (BE 2 + BE 6).
	order := [16]int{3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15}
	var out [36]byte
	dst := 0
	for i, src := range order {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out[dst] = '-'
			dst++
		}
		b := g[src]
		out[dst] = hexDigits[b>>4]
		out[dst+1] = hexDigits[b&0x0f]
		dst += 2
	}
	return string(out[:])
}

// ACE represents a decoded Access Control Entry from a DACL or SACL.
type ACE struct {
	Type                uint8
	Flags               uint8
	AccessMask          uint32
	ObjectFlags         uint32
	ObjectType          *GUID
	InheritedObjectType *GUID
	SID                 SID
	HasObjectFields     bool
	ApplicationData     []byte
	RawBody             []byte
	// Note on NULL vs. empty DACLs: when [ControlDACLPresent] is set and DACL is
	// nil (offset 0), Windows interprets the descriptor as a NULL DACL granting
	// unrestricted access to everyone. An empty DACL (DACL != nil &&
	// len(DACL.ACEs) == 0) grants no access.
}

// ACL represents a decoded Access Control List (DACL or SACL).
type ACL struct {
	Revision uint8
	ACEs     []ACE
}

// SecurityDescriptor represents a decoded self-relative [MS-DTYP]
// SECURITY_DESCRIPTOR.
type SecurityDescriptor struct {
	Revision uint8
	Control  uint16
	Owner    *SID
	Group    *SID
	SACL     *ACL
	DACL     *ACL
}

// Decode parses a self-relative [MS-DTYP] binary nTSecurityDescriptor value.
func Decode(raw []byte) (SecurityDescriptor, error) {
	if len(raw) < sdHeaderSize {
		return SecurityDescriptor{}, fmt.Errorf("%w: shorter than %d-byte header (%d bytes)", ErrMalformed, sdHeaderSize, len(raw))
	}
	rev := raw[0]
	if rev != sdRevision {
		return SecurityDescriptor{}, fmt.Errorf("%w: unsupported revision %d", ErrMalformed, rev)
	}
	control := binary.LittleEndian.Uint16(raw[2:4])
	if control&ControlSelfRelative == 0 {
		return SecurityDescriptor{}, fmt.Errorf("%w: descriptor is not self-relative (control=0x%04x)", ErrMalformed, control)
	}

	sd := SecurityDescriptor{
		Revision: rev,
		Control:  control,
	}
	offsetOwner := binary.LittleEndian.Uint32(raw[4:8])
	offsetGroup := binary.LittleEndian.Uint32(raw[8:12])
	offsetSACL := binary.LittleEndian.Uint32(raw[12:16])
	offsetDACL := binary.LittleEndian.Uint32(raw[16:20])

	if err := decodeOptionalSID(raw, offsetOwner, &sd.Owner); err != nil {
		return SecurityDescriptor{}, fmt.Errorf("owner sid: %w", err)
	}
	if err := decodeOptionalSID(raw, offsetGroup, &sd.Group); err != nil {
		return SecurityDescriptor{}, fmt.Errorf("group sid: %w", err)
	}
	if err := decodeOptionalACL(raw, offsetSACL, &sd.SACL); err != nil {
		return SecurityDescriptor{}, fmt.Errorf("sacl: %w", err)
	}
	if err := decodeOptionalACL(raw, offsetDACL, &sd.DACL); err != nil {
		return SecurityDescriptor{}, fmt.Errorf("dacl: %w", err)
	}
	return sd, nil
}

// DecodeSID decodes a binary Windows SID starting at raw[0], returning the
// decoded SID and total bytes consumed.
func DecodeSID(raw []byte) (SID, int, error) {
	if len(raw) < sidMinSize {
		return SID{}, 0, fmt.Errorf("%w: sid shorter than %d bytes", ErrMalformed, sidMinSize)
	}
	if raw[0] != sidRevision {
		return SID{}, 0, fmt.Errorf("%w: unsupported sid revision %d", ErrMalformed, raw[0])
	}
	count := int(raw[1])
	if count > sidMaxSubAuth {
		return SID{}, 0, fmt.Errorf("%w: sid subauthority count %d exceeds %d", ErrMalformed, count, sidMaxSubAuth)
	}
	total := sidMinSize + sidSubAuthSize*count
	if len(raw) < total {
		return SID{}, 0, fmt.Errorf("%w: sid truncated (need %d, have %d)", ErrMalformed, total, len(raw))
	}
	var auth [6]byte
	copy(auth[:], raw[2:8])
	subs := make([]uint32, count)
	for i := range count {
		offset := sidMinSize + sidSubAuthSize*i
		subs[i] = binary.LittleEndian.Uint32(raw[offset : offset+sidSubAuthSize])
	}
	return SID{
		Revision:            raw[0],
		IdentifierAuthority: auth,
		SubAuthorities:      subs,
	}, total, nil
}

func sliceAtOffset(raw []byte, offset uint32) ([]byte, bool, error) {
	if offset == 0 {
		return nil, false, nil
	}
	if uint64(offset) < sdHeaderSize || uint64(offset) >= uint64(len(raw)) {
		return nil, false, fmt.Errorf("%w: offset %d out of range", ErrMalformed, offset)
	}
	return raw[offset:], true, nil
}

func decodeOptionalSID(raw []byte, offset uint32, dest **SID) error {
	sub, ok, err := sliceAtOffset(raw, offset)
	if err != nil || !ok {
		return err
	}
	sid, _, err := DecodeSID(sub)
	if err != nil {
		return err
	}
	*dest = &sid
	return nil
}

func decodeOptionalACL(raw []byte, offset uint32, dest **ACL) error {
	sub, ok, err := sliceAtOffset(raw, offset)
	if err != nil || !ok {
		return err
	}
	acl, err := decodeACL(sub)
	if err != nil {
		return err
	}
	*dest = &acl
	return nil
}

func decodeACL(raw []byte) (ACL, error) {
	if len(raw) < aclHeaderSize {
		return ACL{}, fmt.Errorf("%w: acl shorter than %d bytes", ErrMalformed, aclHeaderSize)
	}
	rev := raw[0]
	if rev != aclRevisionStd && rev != aclRevisionDS {
		return ACL{}, fmt.Errorf("%w: unsupported acl revision %d", ErrMalformed, rev)
	}
	aclSize := int(binary.LittleEndian.Uint16(raw[2:4]))
	aceCount := int(binary.LittleEndian.Uint16(raw[4:6]))
	if aclSize < aclHeaderSize || aclSize > len(raw) {
		return ACL{}, fmt.Errorf("%w: acl size %d out of range (available %d)", ErrMalformed, aclSize, len(raw))
	}
	if maxACEs := (aclSize - aclHeaderSize) / aceHeaderSize; aceCount > maxACEs {
		return ACL{}, fmt.Errorf("%w: ace count %d exceeds maximum %d for acl size %d", ErrMalformed, aceCount, maxACEs, aclSize)
	}
	aclBytes := raw[:aclSize]
	pos := aclHeaderSize
	aces := make([]ACE, 0, aceCount)
	for i := range aceCount {
		ace, nextPos, err := decodeNextACE(aclBytes, pos, i)
		if err != nil {
			return ACL{}, err
		}
		aces = append(aces, ace)
		pos = nextPos
	}
	return ACL{Revision: rev, ACEs: aces}, nil
}

func decodeNextACE(aclBytes []byte, pos, index int) (ACE, int, error) {
	if pos+aceHeaderSize > len(aclBytes) {
		return ACE{}, 0, fmt.Errorf("%w: ace %d header truncated", ErrMalformed, index)
	}
	aceSize := int(binary.LittleEndian.Uint16(aclBytes[pos+2 : pos+4]))
	if aceSize < aceHeaderSize || pos+aceSize > len(aclBytes) {
		return ACE{}, 0, fmt.Errorf("%w: ace %d size %d out of range", ErrMalformed, index, aceSize)
	}
	ace, err := decodeACE(aclBytes[pos : pos+aceSize])
	if err != nil {
		return ACE{}, 0, fmt.Errorf("ace %d: %w", index, err)
	}
	return ace, pos + aceSize, nil
}

func decodeACE(raw []byte) (ACE, error) {
	ace := ACE{
		Type:  raw[0],
		Flags: raw[1],
	}
	body := raw[aceHeaderSize:]
	switch {
	case isStandardACEType(ace.Type):
		return decodeStandardACE(ace, body)
	case isObjectACEType(ace.Type):
		return decodeObjectACE(ace, body)
	default:
		ace.RawBody = slices.Clone(body)
		return ace, nil
	}
}

func decodeStandardACE(ace ACE, body []byte) (ACE, error) {
	if len(body) < accessMaskSize+sidMinSize {
		return ACE{}, fmt.Errorf("%w: standard ace body too short (%d bytes)", ErrMalformed, len(body))
	}
	ace.AccessMask = binary.LittleEndian.Uint32(body[0:4])
	sid, consumed, err := DecodeSID(body[4:])
	if err != nil {
		return ACE{}, err
	}
	ace.SID = sid
	if rem := body[4+consumed:]; len(rem) > 0 && isCallbackACE(ace.Type) {
		ace.ApplicationData = slices.Clone(rem)
	}
	return ace, nil
}

func decodeObjectACE(ace ACE, body []byte) (ACE, error) {
	if len(body) < accessMaskSize+objectFlagsSize+sidMinSize {
		return ACE{}, fmt.Errorf("%w: object ace body too short (%d bytes)", ErrMalformed, len(body))
	}
	ace.HasObjectFields = true
	ace.AccessMask = binary.LittleEndian.Uint32(body[0:4])
	ace.ObjectFlags = binary.LittleEndian.Uint32(body[4:8])
	pos := 8

	if err := readOptionalGUID(body, &pos, ace.ObjectFlags&ObjectACEObjectTypePresent != 0, "object type", &ace.ObjectType); err != nil {
		return ACE{}, err
	}
	if err := readOptionalGUID(body, &pos, ace.ObjectFlags&ObjectACEInheritedObjectTypePresent != 0, "inherited object type", &ace.InheritedObjectType); err != nil {
		return ACE{}, err
	}

	sid, consumed, err := DecodeSID(body[pos:])
	if err != nil {
		return ACE{}, err
	}
	ace.SID = sid
	if rem := body[pos+consumed:]; len(rem) > 0 && isCallbackACE(ace.Type) {
		ace.ApplicationData = slices.Clone(rem)
	}
	return ace, nil
}

func readOptionalGUID(body []byte, pos *int, present bool, field string, dest **GUID) error {
	if !present {
		return nil
	}
	if *pos+guidByteLen > len(body) {
		return fmt.Errorf("%w: object ace truncated reading %s guid", ErrMalformed, field)
	}
	var g GUID
	copy(g[:], body[*pos:*pos+guidByteLen])
	*pos += guidByteLen
	*dest = &g
	return nil
}

func isCallbackACE(aceType uint8) bool {
	switch aceType {
	case ACETypeAccessAllowedCallback, ACETypeAccessDeniedCallback, ACETypeSystemAuditCallback,
		ACETypeAccessAllowedCallbackObject, ACETypeAccessDeniedCallbackObject, ACETypeSystemAuditCallbackObject:
		return true
	default:
		return false
	}
}
