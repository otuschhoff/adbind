package secdesc

import (
	"cmp"
	"fmt"
	"slices"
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
	var names []string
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
	slices.SortStableFunc(out, func(a, b ACE) int {
		return cmp.Compare(canonicalDACLRank(a), canonicalDACLRank(b))
	})
	return out
}

func canonicalDACLRank(ace ACE) int {
	inherited := ace.Flags&ACEFlagInherited != 0
	switch {
	case isDenyACEType(ace.Type):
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

func isDenyACEType(aceType uint8) bool {
	switch aceType {
	case ACETypeAccessDenied, ACETypeAccessDeniedObject,
		ACETypeAccessDeniedCallback, ACETypeAccessDeniedCallbackObject:
		return true
	default:
		return false
	}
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
