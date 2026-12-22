package secdesc

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	sidAuthorityBits   = 48
	sidAuthorityMax    = (uint64(1) << sidAuthorityBits) - 1
	sidAuthorityBytes  = 6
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
	prefix, rest, ok := strings.Cut(text, "-")
	if !ok || (prefix != "S" && prefix != "s") {
		return SID{}, fmt.Errorf("%w: invalid sid syntax %q", ErrMalformed, text)
	}
	revPart, rest, ok := strings.Cut(rest, "-")
	if !ok {
		return SID{}, fmt.Errorf("%w: invalid sid syntax %q", ErrMalformed, text)
	}
	rev, err := strconv.ParseUint(revPart, decimalBase, bitsPerByte)
	if err != nil || rev != sidRevision {
		return SID{}, fmt.Errorf("%w: invalid sid revision in %q", ErrMalformed, text)
	}
	authPart, subRest, hasSubs := strings.Cut(rest, "-")
	authVal, err := parseSIDAuthority(authPart)
	if err != nil {
		return SID{}, fmt.Errorf("%w: invalid sid authority in %q: %w", ErrMalformed, text, err)
	}
	subs, err := parseSIDSubAuthorities(subRest, hasSubs, text)
	if err != nil {
		return SID{}, err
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

func parseSIDSubAuthorities(rest string, hasSubs bool, full string) ([]uint32, error) {
	if !hasSubs {
		return []uint32{}, nil
	}
	var stack [sidMaxSubAuth]uint32
	count := 0
	for {
		part, next, more := strings.Cut(rest, "-")
		if count >= sidMaxSubAuth {
			return nil, fmt.Errorf("%w: sid subauthority count exceeds %d", ErrMalformed, sidMaxSubAuth)
		}
		v, err := strconv.ParseUint(part, decimalBase, uint32BitSize)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid sid subauthority %q in %q", ErrMalformed, part, full)
		}
		stack[count] = uint32(v)
		count++
		if !more {
			break
		}
		rest = next
	}
	subs := make([]uint32, count)
	copy(subs, stack[:count])
	return subs, nil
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
	return appendSID(make([]byte, 0, sidMinSize+sidSubAuthSize*len(s.SubAuthorities)), s)
}

func appendSID(dst []byte, s SID) ([]byte, error) {
	if s.Revision != sidRevision {
		return nil, fmt.Errorf("%w: unsupported sid revision %d", ErrMalformed, s.Revision)
	}
	if len(s.SubAuthorities) > sidMaxSubAuth {
		return nil, fmt.Errorf("%w: sid subauthority count %d exceeds %d", ErrMalformed, len(s.SubAuthorities), sidMaxSubAuth)
	}
	dst = append(dst, s.Revision, uint8(len(s.SubAuthorities))) //nolint:gosec // Bounded by sidMaxSubAuth (15) above.
	dst = append(dst, s.IdentifierAuthority[:]...)
	for _, sub := range s.SubAuthorities {
		dst = binary.LittleEndian.AppendUint32(dst, sub)
	}
	return dst, nil
}

func stripGUIDBraces(text string) (string, bool) {
	hasOpen := strings.HasPrefix(text, "{")
	hasClose := strings.HasSuffix(text, "}")
	if hasOpen != hasClose {
		return "", false
	}
	if hasOpen {
		return text[1 : len(text)-1], true
	}
	return text, true
}

// ParseGUID parses a canonical hyphenated UUID string (with optional "{...}"
// braces) into a 16-byte Windows mixed-endian [GUID].
func ParseGUID(text string) (GUID, error) {
	s, ok := stripGUIDBraces(text)
	if !ok || len(s) != uuidCanonicalLen ||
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

	const avgACESize = 36
	out := make([]byte, aclHeaderSize, aclHeaderSize+len(acl.ACEs)*avgACESize)
	for i, ace := range acl.ACEs {
		var err error
		out, err = appendACE(out, ace)
		if err != nil {
			return nil, fmt.Errorf("ace %d: %w", i, err)
		}
		if len(out) > math.MaxUint16 {
			return nil, fmt.Errorf("%w: acl size %d exceeds uint16", ErrMalformed, len(out))
		}
	}

	out[0] = rev
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(out)))      //nolint:gosec // Bounded by math.MaxUint16 above.
	binary.LittleEndian.PutUint16(out[4:6], uint16(len(acl.ACEs))) //nolint:gosec // Bounded by math.MaxUint16 above.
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

func appendACE(dst []byte, ace ACE) ([]byte, error) {
	start := len(dst)
	dst = append(dst, ace.Type, ace.Flags, 0, 0)
	var err error
	switch {
	case isStandardACEType(ace.Type):
		dst, err = appendStandardACEBody(dst, ace)
	case isObjectACEType(ace.Type):
		dst, err = appendObjectACEBody(dst, ace)
	default:
		dst = append(dst, ace.RawBody...)
	}
	if err != nil {
		return nil, err
	}

	if pad := (aceAlignment - ((len(dst) - start) % aceAlignment)) % aceAlignment; pad > 0 {
		var zeros [aceAlignment]byte
		dst = append(dst, zeros[:pad]...)
	}
	aceSize := len(dst) - start
	if aceSize > math.MaxUint16 {
		return nil, fmt.Errorf("%w: ace size %d exceeds uint16", ErrMalformed, aceSize)
	}
	binary.LittleEndian.PutUint16(dst[start+2:start+4], uint16(aceSize)) //nolint:gosec // Bounded by math.MaxUint16 above.
	return dst, nil
}

func appendStandardACEBody(dst []byte, ace ACE) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint32(dst, ace.AccessMask)
	dst, err := appendSID(dst, ace.SID)
	if err != nil {
		return nil, err
	}
	if isCallbackACE(ace.Type) && len(ace.ApplicationData) > 0 {
		dst = append(dst, ace.ApplicationData...)
	}
	return dst, nil
}

func appendObjectACEBody(dst []byte, ace ACE) ([]byte, error) {
	var objFlags uint32
	if ace.ObjectType != nil {
		objFlags |= ObjectACEObjectTypePresent
	}
	if ace.InheritedObjectType != nil {
		objFlags |= ObjectACEInheritedObjectTypePresent
	}
	dst = binary.LittleEndian.AppendUint32(dst, ace.AccessMask)
	dst = binary.LittleEndian.AppendUint32(dst, objFlags)
	if ace.ObjectType != nil {
		dst = append(dst, ace.ObjectType[:]...)
	}
	if ace.InheritedObjectType != nil {
		dst = append(dst, ace.InheritedObjectType[:]...)
	}
	dst, err := appendSID(dst, ace.SID)
	if err != nil {
		return nil, err
	}
	if isCallbackACE(ace.Type) && len(ace.ApplicationData) > 0 {
		dst = append(dst, ace.ApplicationData...)
	}
	return dst, nil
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
