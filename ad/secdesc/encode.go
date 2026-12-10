package secdesc

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

const (
	sidAuthorityBits   = 48
	sidAuthorityMax    = (uint64(1) << sidAuthorityBits) - 1
	sidAuthorityBytes  = 6
	sidMinParts        = 3
	aceAlignment       = 4
	hexBase            = 16
	uuidCanonicalLen   = 36
	uuidCompactHexLen  = 32
	uuidDashPos1       = 8
	uuidDashPos2       = 13
	uuidDashPos3       = 18
	uuidDashPos4       = 23
	uint32BitSize      = 32
	sdOffsetOwnerStart = 4
	sdOffsetGroupStart = 8
	sdOffsetSACLStart  = 12
	sdOffsetDACLStart  = 16
)

// ParseSID parses a string Security Identifier in standard "S-1-<auth>[-<sub>...]"
// notation. The identifier authority may be decimal or "0x"-prefixed hex (up to
// 48 bits), and up to 15 uint32 subauthorities are permitted.
func ParseSID(text string) (SID, error) {
	parts := strings.Split(text, "-")
	if len(parts) < sidMinParts || (parts[0] != "S" && parts[0] != "s") {
		return SID{}, fmt.Errorf("%w: invalid sid syntax %q", ErrMalformed, text)
	}
	rev, err := strconv.ParseUint(parts[1], decimalBase, bitsPerByte)
	if err != nil || rev != sidRevision {
		return SID{}, fmt.Errorf("%w: invalid sid revision in %q", ErrMalformed, text)
	}
	authVal, err := parseSIDAuthority(parts[2])
	if err != nil {
		return SID{}, fmt.Errorf("%w: invalid sid authority in %q: %w", ErrMalformed, text, err)
	}
	subParts := parts[sidMinParts:]
	if len(subParts) > sidMaxSubAuth {
		return SID{}, fmt.Errorf("%w: sid subauthority count %d exceeds %d", ErrMalformed, len(subParts), sidMaxSubAuth)
	}
	subs := make([]uint32, len(subParts))
	for i, part := range subParts {
		v, parseErr := strconv.ParseUint(part, decimalBase, uint32BitSize)
		if parseErr != nil {
			return SID{}, fmt.Errorf("%w: invalid sid subauthority %q in %q", ErrMalformed, part, text)
		}
		subs[i] = uint32(v)
	}
	var auth [sidAuthorityBytes]byte
	for i := sidAuthorityBytes - 1; i >= 0; i-- {
		auth[i] = byte(authVal & math.MaxUint8)
		authVal >>= bitsPerByte
	}
	return SID{
		Revision:            sidRevision,
		IdentifierAuthority: auth,
		SubAuthorities:      subs,
	}, nil
}

func parseSIDAuthority(raw string) (uint64, error) {
	var val uint64
	var err error
	if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") {
		val, err = strconv.ParseUint(raw[2:], hexBase, sidAuthorityBits)
	} else {
		val, err = strconv.ParseUint(raw, decimalBase, sidAuthorityBits)
	}
	if err != nil || val > sidAuthorityMax {
		return 0, fmt.Errorf("%w: authority out of 48-bit range", ErrMalformed)
	}
	return val, nil
}

// EncodeSID serializes s into its binary [MS-DTYP] §2.4.2.2 wire format.
func EncodeSID(s SID) ([]byte, error) {
	if s.Revision != sidRevision {
		return nil, fmt.Errorf("%w: unsupported sid revision %d", ErrMalformed, s.Revision)
	}
	if len(s.SubAuthorities) > sidMaxSubAuth {
		return nil, fmt.Errorf("%w: sid subauthority count %d exceeds %d", ErrMalformed, len(s.SubAuthorities), sidMaxSubAuth)
	}
	out := make([]byte, sidMinSize+sidSubAuthSize*len(s.SubAuthorities))
	out[0] = s.Revision
	out[1] = uint8(len(s.SubAuthorities)) //nolint:gosec // Bounded by sidMaxSubAuth (15) above.
	copy(out[2:sidMinSize], s.IdentifierAuthority[:])
	for i, sub := range s.SubAuthorities {
		offset := sidMinSize + sidSubAuthSize*i
		binary.LittleEndian.PutUint32(out[offset:offset+sidSubAuthSize], sub)
	}
	return out, nil
}

// ParseGUID parses a canonical hyphenated UUID string (with optional "{...}"
// braces) into a 16-byte Windows mixed-endian [GUID].
func ParseGUID(text string) (GUID, error) {
	s := strings.TrimPrefix(strings.TrimSuffix(text, "}"), "{")
	if len(s) != uuidCanonicalLen ||
		s[uuidDashPos1] != '-' || s[uuidDashPos2] != '-' ||
		s[uuidDashPos3] != '-' || s[uuidDashPos4] != '-' {
		return GUID{}, fmt.Errorf("%w: invalid guid syntax %q", ErrMalformed, text)
	}
	var hexBuf [uuidCompactHexLen]byte
	copy(hexBuf[0:8], s[0:8])
	copy(hexBuf[8:12], s[9:13])
	copy(hexBuf[12:16], s[14:18])
	copy(hexBuf[16:20], s[19:23])
	copy(hexBuf[20:32], s[24:36])

	var be [guidByteLen]byte
	if _, err := hex.Decode(be[:], hexBuf[:]); err != nil {
		return GUID{}, fmt.Errorf("%w: invalid guid hex %q: %w", ErrMalformed, text, err)
	}
	// Convert RFC 4122 big-endian bytes to Windows mixed-endian GUID layout.
	order := [guidByteLen]int{3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15}
	var out GUID
	for i, src := range order {
		out[src] = be[i]
	}
	return out, nil
}

// Encode serializes sd into a self-relative [MS-DTYP] binary
// SECURITY_DESCRIPTOR suitable for writing to Active Directory's
// nTSecurityDescriptor attribute.
//
// Revision defaults to 1 when 0. [ControlSelfRelative] is always set in the
// encoded header. [ControlDACLPresent] and [ControlSACLPresent] are set
// automatically when DACL or SACL is non-nil; setting [ControlDACLPresent]
// with DACL == nil encodes a Windows NULL DACL.
func Encode(sd SecurityDescriptor) ([]byte, error) {
	rev := sd.Revision
	if rev == 0 {
		rev = sdRevision
	}
	if rev != sdRevision {
		return nil, fmt.Errorf("%w: unsupported revision %d", ErrMalformed, rev)
	}

	saclBytes, err := encodeOptionalACL(sd.SACL)
	if err != nil {
		return nil, fmt.Errorf("sacl: %w", err)
	}
	daclBytes, err := encodeOptionalACL(sd.DACL)
	if err != nil {
		return nil, fmt.Errorf("dacl: %w", err)
	}
	ownerBytes, err := encodeOptionalSID(sd.Owner)
	if err != nil {
		return nil, fmt.Errorf("owner sid: %w", err)
	}
	groupBytes, err := encodeOptionalSID(sd.Group)
	if err != nil {
		return nil, fmt.Errorf("group sid: %w", err)
	}

	totalLen := sdHeaderSize + len(saclBytes) + len(daclBytes) + len(ownerBytes) + len(groupBytes)
	if uint64(totalLen) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: security descriptor size %d exceeds uint32", ErrMalformed, totalLen)
	}

	control := sd.Control | ControlSelfRelative
	if sd.SACL != nil {
		control |= ControlSACLPresent
	}
	if sd.DACL != nil {
		control |= ControlDACLPresent
	}

	out := make([]byte, sdHeaderSize, totalLen)
	out[0] = rev
	binary.LittleEndian.PutUint16(out[2:4], control)

	out = appendSDSection(out, sdOffsetSACLStart, saclBytes)
	out = appendSDSection(out, sdOffsetDACLStart, daclBytes)
	out = appendSDSection(out, sdOffsetOwnerStart, ownerBytes)
	out = appendSDSection(out, sdOffsetGroupStart, groupBytes)
	return out, nil
}

func appendSDSection(out []byte, headerOffset int, section []byte) []byte {
	if len(section) == 0 {
		return out
	}
	binary.LittleEndian.PutUint32(out[headerOffset:headerOffset+sidSubAuthSize], uint32(len(out))) //nolint:gosec // Total size bounded by math.MaxUint32 in Encode.
	return append(out, section...)
}

func encodeOptionalSID(s *SID) ([]byte, error) {
	if s == nil {
		return nil, nil
	}
	return EncodeSID(*s)
}

func encodeOptionalACL(acl *ACL) ([]byte, error) {
	if acl == nil {
		return nil, nil
	}
	return encodeACL(*acl)
}

func encodeACL(acl ACL) ([]byte, error) {
	if len(acl.ACEs) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: ace count %d exceeds uint16", ErrMalformed, len(acl.ACEs))
	}
	rev := acl.Revision
	if rev == 0 {
		rev = defaultACLRevision(acl.ACEs)
	}
	if rev != aclRevisionStd && rev != aclRevisionDS {
		return nil, fmt.Errorf("%w: unsupported acl revision %d", ErrMalformed, rev)
	}

	encodedACEs := make([][]byte, len(acl.ACEs))
	totalSize := aclHeaderSize
	for i, ace := range acl.ACEs {
		buf, err := encodeACE(ace)
		if err != nil {
			return nil, fmt.Errorf("ace %d: %w", i, err)
		}
		encodedACEs[i] = buf
		totalSize += len(buf)
	}
	if totalSize > math.MaxUint16 {
		return nil, fmt.Errorf("%w: acl size %d exceeds uint16", ErrMalformed, totalSize)
	}

	out := make([]byte, aclHeaderSize, totalSize)
	out[0] = rev
	binary.LittleEndian.PutUint16(out[2:4], uint16(totalSize))
	binary.LittleEndian.PutUint16(out[4:6], uint16(len(acl.ACEs))) //nolint:gosec // Bounded by math.MaxUint16 above.
	for _, buf := range encodedACEs {
		out = append(out, buf...)
	}
	return out, nil
}

func defaultACLRevision(aces []ACE) uint8 {
	for _, ace := range aces {
		if isObjectACEType(ace.Type) {
			return aclRevisionDS
		}
	}
	return aclRevisionStd
}

func encodeACE(ace ACE) ([]byte, error) {
	var body []byte
	var err error
	switch {
	case isStandardACEType(ace.Type):
		body, err = encodeStandardACEBody(ace)
	case isObjectACEType(ace.Type):
		body, err = encodeObjectACEBody(ace)
	default:
		body = slices.Clone(ace.RawBody)
	}
	if err != nil {
		return nil, err
	}

	rawSize := aceHeaderSize + len(body)
	paddedSize := alignUp(rawSize, aceAlignment)
	if paddedSize > math.MaxUint16 {
		return nil, fmt.Errorf("%w: ace size %d exceeds uint16", ErrMalformed, paddedSize)
	}
	out := make([]byte, paddedSize)
	out[0] = ace.Type
	out[1] = ace.Flags
	binary.LittleEndian.PutUint16(out[2:4], uint16(paddedSize)) //nolint:gosec // Bounded by math.MaxUint16 above.
	copy(out[aceHeaderSize:], body)
	return out, nil
}

func encodeStandardACEBody(ace ACE) ([]byte, error) {
	sidBytes, err := EncodeSID(ace.SID)
	if err != nil {
		return nil, err
	}
	appLen := 0
	if isCallbackACE(ace.Type) {
		appLen = len(ace.ApplicationData)
	}
	body := make([]byte, accessMaskSize+len(sidBytes)+appLen)
	binary.LittleEndian.PutUint32(body[0:accessMaskSize], ace.AccessMask)
	copy(body[accessMaskSize:], sidBytes)
	if appLen > 0 {
		copy(body[accessMaskSize+len(sidBytes):], ace.ApplicationData)
	}
	return body, nil
}

func encodeObjectACEBody(ace ACE) ([]byte, error) {
	sidBytes, err := EncodeSID(ace.SID)
	if err != nil {
		return nil, err
	}
	var objFlags uint32
	guidBytes := 0
	if ace.ObjectType != nil {
		objFlags |= ObjectACEObjectTypePresent
		guidBytes += guidByteLen
	}
	if ace.InheritedObjectType != nil {
		objFlags |= ObjectACEInheritedObjectTypePresent
		guidBytes += guidByteLen
	}
	appLen := 0
	if isCallbackACE(ace.Type) {
		appLen = len(ace.ApplicationData)
	}

	body := make([]byte, accessMaskSize+objectFlagsSize+guidBytes+len(sidBytes)+appLen)
	binary.LittleEndian.PutUint32(body[0:accessMaskSize], ace.AccessMask)
	binary.LittleEndian.PutUint32(body[accessMaskSize:accessMaskSize+objectFlagsSize], objFlags)
	pos := accessMaskSize + objectFlagsSize
	if ace.ObjectType != nil {
		copy(body[pos:pos+guidByteLen], ace.ObjectType[:])
		pos += guidByteLen
	}
	if ace.InheritedObjectType != nil {
		copy(body[pos:pos+guidByteLen], ace.InheritedObjectType[:])
		pos += guidByteLen
	}
	copy(body[pos:], sidBytes)
	if appLen > 0 {
		copy(body[pos+len(sidBytes):], ace.ApplicationData)
	}
	return body, nil
}

func isStandardACEType(aceType uint8) bool {
	switch aceType {
	case ACETypeAccessAllowed, ACETypeAccessDenied, ACETypeSystemAudit, ACETypeSystemAlarm,
		ACETypeAccessAllowedCallback, ACETypeAccessDeniedCallback, ACETypeSystemAuditCallback,
		ACETypeSystemMandatoryLabel:
		return true
	default:
		return false
	}
}

func isObjectACEType(aceType uint8) bool {
	switch aceType {
	case ACETypeAccessAllowedObject, ACETypeAccessDeniedObject, ACETypeSystemAuditObject, ACETypeSystemAlarmObject,
		ACETypeAccessAllowedCallbackObject, ACETypeAccessDeniedCallbackObject, ACETypeSystemAuditCallbackObject:
		return true
	default:
		return false
	}
}

func alignUp(n, align int) int {
	rem := n % align
	if rem == 0 {
		return n
	}
	return n + (align - rem)
}
