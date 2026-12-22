package secdesc

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"math/bits"
	"slices"
)

var (
	// ErrInheritedACE is returned when a caller explicitly targets an inherited
	// ACE for direct removal on an object.
	ErrInheritedACE = errors.New("inherited ACE cannot be removed directly")
	// ErrIndexOutOfRange is returned when a 1-based ACE index is outside [1, len(aces)].
	ErrIndexOutOfRange = errors.New("ACE index out of range")
)

// Active Directory and Windows standard/generic access mask rights
// ([MS-ADTS] §5.1.3.2 and [MS-DTYP] §2.4.3).
const (
	RightCreateChild          uint32 = 0x00000001
	RightDeleteChild          uint32 = 0x00000002
	RightListChildren         uint32 = 0x00000004
	RightSelfWrite            uint32 = 0x00000008
	RightReadProperty         uint32 = 0x00000010
	RightWriteProperty        uint32 = 0x00000020
	RightDeleteTree           uint32 = 0x00000040
	RightListObject           uint32 = 0x00000080
	RightExtendedRight        uint32 = 0x00000100
	RightDelete               uint32 = 0x00010000
	RightReadControl          uint32 = 0x00020000
	RightWriteDAC             uint32 = 0x00040000
	RightWriteOwner           uint32 = 0x00080000
	RightSynchronize          uint32 = 0x00100000
	RightAccessSystemSecurity uint32 = 0x01000000
	RightMaximumAllowed       uint32 = 0x02000000
	RightGenericAll           uint32 = 0x10000000
	RightGenericExecute       uint32 = 0x20000000
	RightGenericWrite         uint32 = 0x40000000
	RightGenericRead          uint32 = 0x80000000
)

type accessRightDef struct {
	bit  uint32
	name string
}

// FormatAccessMask returns the names of all standard/AD access rights set in
// mask in deterministic bit order.
func FormatAccessMask(mask uint32) []string {
	if mask == 0 {
		return nil
	}
	rights := [...]accessRightDef{
		{RightCreateChild, "CREATE_CHILD"},
		{RightDeleteChild, "DELETE_CHILD"},
		{RightListChildren, "LIST_CHILDREN"},
		{RightSelfWrite, "SELF_WRITE"},
		{RightReadProperty, "READ_PROPERTY"},
		{RightWriteProperty, "WRITE_PROPERTY"},
		{RightDeleteTree, "DELETE_TREE"},
		{RightListObject, "LIST_OBJECT"},
		{RightExtendedRight, "EXTENDED_RIGHT"},
		{RightDelete, "DELETE"},
		{RightReadControl, "READ_CONTROL"},
		{RightWriteDAC, "WRITE_DAC"},
		{RightWriteOwner, "WRITE_OWNER"},
		{RightSynchronize, "SYNCHRONIZE"},
		{RightAccessSystemSecurity, "ACCESS_SYSTEM_SECURITY"},
		{RightMaximumAllowed, "MAXIMUM_ALLOWED"},
		{RightGenericAll, "GENERIC_ALL"},
		{RightGenericExecute, "GENERIC_EXECUTE"},
		{RightGenericWrite, "GENERIC_WRITE"},
		{RightGenericRead, "GENERIC_READ"},
	}
	names := make([]string, 0, min(bits.OnesCount32(mask), len(rights)))
	for _, right := range rights {
		if mask&right.bit != 0 {
			names = append(names, right.name)
		}
	}
	return names
}

// DecodeGUID validates a 16-byte raw binary Windows mixed-endian GUID.
func DecodeGUID(raw []byte) (GUID, error) {
	if len(raw) != guidByteLen {
		return GUID{}, fmt.Errorf("%w: guid must be %d bytes, got %d", ErrMalformed, guidByteLen, len(raw))
	}
	var g GUID
	copy(g[:], raw)
	return g, nil
}

// Bytes returns a caller-owned 16-byte copy of g in Windows mixed-endian wire order.
func (g GUID) Bytes() []byte {
	out := make([]byte, guidByteLen)
	copy(out, g[:])
	return out
}

const (
	daclRankExplicitDeny = iota
	daclRankExplicitAllow
	daclRankInheritedDeny
	daclRankInheritedAllow
	daclRankOther
)

// SortCanonicalDACL returns a caller-owned copy of aces sorted stably into
// Windows canonical DACL order:
//  1. Explicit deny ACEs
//  2. Explicit allow ACEs
//  3. Inherited deny ACEs
//  4. Inherited allow ACEs
//  5. Other ACE types (if any)
//
// Relative order within each category is preserved.
func SortCanonicalDACL(aces []ACE) []ACE {
	if len(aces) == 0 {
		return nil
	}
	out := make([]ACE, len(aces))
	for i, ace := range aces {
		out[i] = cloneACE(ace)
	}
	sortCanonicalDACLInPlace(out)
	return out
}

func sortCanonicalDACLInPlace(aces []ACE) {
	slices.SortStableFunc(aces, func(a, b ACE) int {
		return cmp.Compare(canonicalDACLRank(a), canonicalDACLRank(b))
	})
}

func canonicalDACLRank(ace ACE) int {
	inherited := ace.Flags&ACEFlagInherited != 0
	switch {
	case IsDenyACEType(ace.Type):
		if inherited {
			return daclRankInheritedDeny
		}
		return daclRankExplicitDeny
	case isAllowACEType(ace.Type):
		if inherited {
			return daclRankInheritedAllow
		}
		return daclRankExplicitAllow
	default:
		return daclRankOther
	}
}

// IsDenyACEType reports whether aceType is one of the Windows access-denied
// ACE types (AccessDenied, AccessDeniedObject, AccessDeniedCallback, or
// AccessDeniedCallbackObject).
func IsDenyACEType(aceType uint8) bool {
	switch aceType {
	case ACETypeAccessDenied, ACETypeAccessDeniedObject,
		ACETypeAccessDeniedCallback, ACETypeAccessDeniedCallbackObject:
		return true
	default:
		return false
	}
}

// NewACE constructs a standard or object [ACE] for sid with the given access
// mask and deny/allow disposition. When objectType or inheritedObjectType is
// non-nil, an object ACE is created with HasObjectFields=true and the
// corresponding ObjectFlags bits set. Input slices and GUID pointers are copied.
func NewACE(deny bool, mask uint32, sid SID, objectType, inheritedObjectType *GUID) ACE {
	ace := ACE{
		Type:       aceTypeFor(deny, objectType != nil || inheritedObjectType != nil),
		AccessMask: mask,
		SID: SID{
			Revision:            sid.Revision,
			IdentifierAuthority: sid.IdentifierAuthority,
			SubAuthorities:      slices.Clone(sid.SubAuthorities),
		},
	}
	if objectType == nil && inheritedObjectType == nil {
		return ace
	}
	ace.HasObjectFields = true
	if objectType != nil {
		cp := *objectType
		ace.ObjectType = &cp
		ace.ObjectFlags |= ObjectACEObjectTypePresent
	}
	if inheritedObjectType != nil {
		cp := *inheritedObjectType
		ace.InheritedObjectType = &cp
		ace.ObjectFlags |= ObjectACEInheritedObjectTypePresent
	}
	return ace
}

func aceTypeFor(deny, isObject bool) uint8 {
	if isObject {
		if deny {
			return ACETypeAccessDeniedObject
		}
		return ACETypeAccessAllowedObject
	}
	if deny {
		return ACETypeAccessDenied
	}
	return ACETypeAccessAllowed
}

// EqualACE reports whether a and b have identical type, flags, access mask,
// SID, object/inherited GUID fields, ApplicationData, and RawBody.
func EqualACE(a, b ACE) bool {
	return a.Type == b.Type &&
		a.Flags == b.Flags &&
		a.AccessMask == b.AccessMask &&
		a.HasObjectFields == b.HasObjectFields &&
		a.ObjectFlags == b.ObjectFlags &&
		sidEqual(a.SID, b.SID) &&
		equalGUIDPtr(a.ObjectType, b.ObjectType) &&
		equalGUIDPtr(a.InheritedObjectType, b.InheritedObjectType) &&
		bytes.Equal(a.ApplicationData, b.ApplicationData) &&
		bytes.Equal(a.RawBody, b.RawBody)
}

func equalGUIDPtr(a, b *GUID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// InsertACECanonical returns (aces, false) if an identical non-inherited ACE
// already exists in aces. Otherwise it appends added and returns a canonically
// sorted caller-owned slice and true.
func InsertACECanonical(aces []ACE, added ACE) ([]ACE, bool) {
	for _, existing := range aces {
		if existing.Flags&ACEFlagInherited == 0 && EqualACE(existing, added) {
			return aces, false
		}
	}
	out := make([]ACE, len(aces)+1)
	for i, ace := range aces {
		out[i] = cloneACE(ace)
	}
	out[len(aces)] = cloneACE(added)
	sortCanonicalDACLInPlace(out)
	return out, true
}

// BuildDACL constructs a self-relative DACL-only [SecurityDescriptor] from
// control and aces, clearing [ControlSACLPresent], setting
// [ControlSelfRelative]|[ControlDACLPresent], and choosing ACL revision 4 when
// any ACE carries object fields (or 2 otherwise). Input ACEs are cloned.
func BuildDACL(control uint16, aces []ACE) SecurityDescriptor {
	rev := uint8(aclRevisionStd)
	cloned := make([]ACE, len(aces))
	for i, ace := range aces {
		if ace.HasObjectFields || isObjectACEType(ace.Type) {
			rev = aclRevisionDS
		}
		cloned[i] = cloneACE(ace)
	}
	return SecurityDescriptor{
		Revision: sdRevision,
		Control:  (control &^ ControlSACLPresent) | ControlSelfRelative | ControlDACLPresent,
		DACL:     &ACL{Revision: rev, ACEs: cloned},
	}
}

// RemovedACE records an ACE removed from a DACL along with its original 1-based index.
type RemovedACE struct {
	Index int
	ACE   ACE
}

// ACEFilter selects explicit (non-inherited) ACEs to remove in [RemoveACEsMatching].
// Zero/nil fields act as wildcards.
type ACEFilter struct {
	SID        *SID
	Deny       *bool
	AccessMask uint32
	ObjectType *GUID
}

// RemoveACEsByIndex removes explicit ACEs at the given 1-based indexes from aces.
// It returns [ErrIndexOutOfRange] if any index is outside [1, len(aces)], or
// [ErrInheritedACE] if a targeted ACE has [ACEFlagInherited] set.
func RemoveACEsByIndex(aces []ACE, indexes []int) ([]ACE, []RemovedACE, error) {
	if len(indexes) == 0 {
		kept := make([]ACE, len(aces))
		for i, ace := range aces {
			kept[i] = cloneACE(ace)
		}
		return kept, nil, nil
	}
	idxSet := make(map[int]struct{}, len(indexes))
	for _, idx := range indexes {
		if idx < 1 || idx > len(aces) {
			return nil, nil, fmt.Errorf("%w: %d (valid 1-%d)", ErrIndexOutOfRange, idx, len(aces))
		}
		idxSet[idx] = struct{}{}
	}
	kept := make([]ACE, 0, len(aces))
	removed := make([]RemovedACE, 0, len(idxSet))
	for i, ace := range aces {
		idx := i + 1
		if _, targeted := idxSet[idx]; !targeted {
			kept = append(kept, cloneACE(ace))
			continue
		}
		if ace.Flags&ACEFlagInherited != 0 {
			return nil, nil, fmt.Errorf("%w: ACE #%d", ErrInheritedACE, idx)
		}
		removed = append(removed, RemovedACE{Index: idx, ACE: cloneACE(ace)})
	}
	return kept, removed, nil
}

// RemoveACEsMatching removes all explicit (non-inherited) ACEs matching filter.
// Inherited ACEs are always preserved.
func RemoveACEsMatching(aces []ACE, filter ACEFilter) ([]ACE, []RemovedACE) {
	kept := make([]ACE, 0, len(aces))
	var removed []RemovedACE
	for i, ace := range aces {
		if ace.Flags&ACEFlagInherited != 0 || !matchesACEFilter(ace, filter) {
			kept = append(kept, cloneACE(ace))
			continue
		}
		removed = append(removed, RemovedACE{Index: i + 1, ACE: cloneACE(ace)})
	}
	return kept, removed
}

func matchesACEFilter(ace ACE, filter ACEFilter) bool {
	if filter.SID != nil && !sidEqual(ace.SID, *filter.SID) {
		return false
	}
	if filter.Deny != nil && IsDenyACEType(ace.Type) != *filter.Deny {
		return false
	}
	if filter.AccessMask != 0 && ace.AccessMask != filter.AccessMask {
		return false
	}
	if filter.ObjectType != nil && (ace.ObjectType == nil || *ace.ObjectType != *filter.ObjectType) {
		return false
	}
	return true
}

func isAllowACEType(aceType uint8) bool {
	switch aceType {
	case ACETypeAccessAllowed, ACETypeAccessAllowedObject,
		ACETypeAccessAllowedCallback, ACETypeAccessAllowedCallbackObject:
		return true
	default:
		return false
	}
}

func cloneACE(ace ACE) ACE {
	ace.SID.SubAuthorities = slices.Clone(ace.SID.SubAuthorities)
	ace.ApplicationData = slices.Clone(ace.ApplicationData)
	ace.RawBody = slices.Clone(ace.RawBody)
	if ace.ObjectType != nil {
		cp := *ace.ObjectType
		ace.ObjectType = &cp
	}
	if ace.InheritedObjectType != nil {
		cp := *ace.InheritedObjectType
		ace.InheritedObjectType = &cp
	}
	return ace
}
