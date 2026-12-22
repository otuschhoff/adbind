package secdesc

import (
	"fmt"
	"math/bits"
	"slices"
	"strconv"
	"strings"
)

type wellKnownSIDEntry struct {
	sid  string
	name string
}

func wellKnownSIDs() [24]wellKnownSIDEntry {
	return [24]wellKnownSIDEntry{
		{sid: "S-1-0-0", name: "Null SID"},
		{sid: "S-1-1-0", name: "Everyone"},
		{sid: "S-1-2-0", name: "Local"},
		{sid: "S-1-3-0", name: "Creator Owner"},
		{sid: "S-1-3-1", name: "Creator Group"},
		{sid: "S-1-3-4", name: "Owner Rights"},
		{sid: "S-1-5-7", name: "Anonymous Logon"},
		{sid: "S-1-5-9", name: "Enterprise Domain Controllers"},
		{sid: "S-1-5-10", name: "SELF"},
		{sid: "S-1-5-11", name: "Authenticated Users"},
		{sid: "S-1-5-18", name: "SYSTEM"},
		{sid: "S-1-5-19", name: "LOCAL SERVICE"},
		{sid: "S-1-5-20", name: "NETWORK SERVICE"},
		{sid: "S-1-5-32-544", name: "Administrators"},
		{sid: "S-1-5-32-545", name: "Users"},
		{sid: "S-1-5-32-546", name: "Guests"},
		{sid: "S-1-5-32-548", name: "Account Operators"},
		{sid: "S-1-5-32-549", name: "Server Operators"},
		{sid: "S-1-5-32-550", name: "Print Operators"},
		{sid: "S-1-5-32-551", name: "Backup Operators"},
		{sid: "S-1-5-32-552", name: "Replicator"},
		{sid: "S-1-5-32-554", name: "Pre-Windows 2000 Compatible Access"},
		{sid: "S-1-5-32-560", name: "Windows Authorization Access Group"},
		{sid: "S-1-5-32-561", name: "Terminal Server License Servers"},
	}
}

// WellKnownSIDName maps a well-known Windows Security Identifier string
// (such as "S-1-1-0" or "S-1-5-18") to its canonical display name.
func WellKnownSIDName(sid string) (string, bool) {
	target := strings.TrimSpace(sid)
	for _, entry := range wellKnownSIDs() {
		if strings.EqualFold(entry.sid, target) {
			return entry.name, true
		}
	}
	return "", false
}

// LookupWellKnownSID resolves a well-known Windows Security Identifier display
// name (case-insensitive, such as "Everyone", "SYSTEM", "Authenticated Users",
// or "Administrators") to its parsed [SID] and canonical display name.
func LookupWellKnownSID(name string) (SID, string, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return SID{}, "", false
	}
	for _, entry := range wellKnownSIDs() {
		if strings.EqualFold(entry.name, trimmed) {
			parsed, err := ParseSID(entry.sid)
			if err != nil {
				return SID{}, "", false
			}
			return parsed, entry.name, true
		}
	}
	return SID{}, "", false
}

type schemaGUIDEntry struct {
	guid string
	name string
}

func wellKnownSchemaGUIDs() [17]schemaGUIDEntry {
	return [17]schemaGUIDEntry{
		{guid: "bf9679c0-0de6-11d0-a285-00aa003049e2", name: "member"},
		{guid: "bc0ac240-79a9-11d0-9020-00c04fc2d4cf", name: "Membership-Property-Set"},
		{guid: "00299570-246d-11d0-a768-00aa006e0529", name: "User-Force-Change-Password"},
		{guid: "ab721a53-1e2f-11d0-9819-00aa0040529b", name: "User-Change-Password"},
		{guid: "ab721a54-1e2f-11d0-9819-00aa0040529b", name: "Send-As"},
		{guid: "ab721a56-1e2f-11d0-9819-00aa0040529b", name: "Receive-As"},
		{guid: "59ba2f42-79a2-11d0-9020-00c04fc2d3cf", name: "General-Information"},
		{guid: "77b5b886-944a-11d1-aebd-0000f80367c1", name: "Personal-Information"},
		{guid: "e48d0154-bcf8-11d1-8702-00c04fb96050", name: "Public-Information"},
		{guid: "4c164200-20c0-11d0-a768-00aa006e0529", name: "User-Account-Restrictions"},
		{guid: "bf967a68-0de6-11d0-a285-00aa003049e2", name: "userAccountControl"},
		{guid: "bf967a0a-0de6-11d0-a285-00aa003049e2", name: "pwdLastSet"},
		{guid: "28630ebf-41d5-11d1-a9c1-0000f80367c1", name: "lockoutTime"},
		{guid: "bf967915-0de6-11d0-a285-00aa003049e2", name: "accountExpires"},
		{guid: "0296c120-40da-11d1-a9c0-0000f80367c1", name: "managedBy"},
		{guid: "450f8f66-288b-11d2-a9cf-00c04f8eedd8", name: "uidNumber"},
		{guid: "450f8f67-288b-11d2-a9cf-00c04f8eedd8", name: "gidNumber"},
	}
}

// WellKnownSchemaGUIDName resolves a canonical AD schema/extended-right/property-set
// GUID string (with optional "{...}" braces, case-insensitive) to its name.
func WellKnownSchemaGUIDName(guid string) (string, bool) {
	trimmed, ok := stripGUIDBraces(strings.TrimSpace(guid))
	if !ok {
		return "", false
	}
	for _, entry := range wellKnownSchemaGUIDs() {
		if strings.EqualFold(entry.guid, trimmed) {
			return entry.name, true
		}
	}
	return "", false
}

// LookupSchemaGUID resolves either a well-known AD schema/extended-right/property-set
// name (case-insensitive, including "reset-password" as an alias for
// "User-Force-Change-Password") or a canonical GUID string into a [GUID].
func LookupSchemaGUID(nameOrGUID string) (GUID, bool) {
	trimmed := strings.TrimSpace(nameOrGUID)
	if trimmed == "" {
		return GUID{}, false
	}
	if strings.EqualFold(trimmed, "reset-password") {
		trimmed = "User-Force-Change-Password"
	}
	for _, entry := range wellKnownSchemaGUIDs() {
		if strings.EqualFold(entry.name, trimmed) {
			g, err := ParseGUID(entry.guid)
			return g, err == nil
		}
	}
	g, err := ParseGUID(trimmed)
	if err != nil {
		return GUID{}, false
	}
	return g, true
}

// ParseAccessMask parses a comma-separated list of AD access right names
// (e.g. "WriteProperty, ReadProperty", "WRITE_PROPERTY", "GenericAll") and/or
// "0x"-prefixed hex literals into a combined uint32 bitmask.
func ParseAccessMask(spec string) (uint32, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return 0, fmt.Errorf("%w: empty access mask specification", ErrMalformed)
	}
	var mask uint32
	for raw := range strings.SplitSeq(trimmed, ",") {
		token := strings.TrimSpace(raw)
		if token == "" {
			return 0, fmt.Errorf("%w: empty token in access mask %q", ErrMalformed, spec)
		}
		bit, ok := parseAccessRightToken(token)
		if !ok {
			return 0, fmt.Errorf("%w: unknown access right %q", ErrMalformed, token)
		}
		mask |= bit
	}
	return mask, nil
}

func parseAccessRightToken(token string) (uint32, bool) {
	if strings.HasPrefix(token, "0x") || strings.HasPrefix(token, "0X") {
		v, err := strconv.ParseUint(token[2:], hexBase, uint32BitSize)
		if err != nil {
			return 0, false
		}
		return uint32(v), true
	}
	const maxNormalizedRightLen = 32
	var buf [maxNormalizedRightLen]byte
	n := 0
	for i := range len(token) {
		c := token[i]
		if c == '_' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if n >= len(buf) {
			return 0, false
		}
		buf[n] = c
		n++
	}
	switch string(buf[:n]) {
	case "CREATECHILD":
		return RightCreateChild, true
	case "DELETECHILD":
		return RightDeleteChild, true
	case "LISTCHILDREN":
		return RightListChildren, true
	case "SELFWRITE", "SELF":
		return RightSelfWrite, true
	case "READPROPERTY":
		return RightReadProperty, true
	case "WRITEPROPERTY":
		return RightWriteProperty, true
	case "DELETETREE":
		return RightDeleteTree, true
	case "LISTOBJECT":
		return RightListObject, true
	case "EXTENDEDRIGHT", "CONTROLACCESS":
		return RightExtendedRight, true
	case "DELETE":
		return RightDelete, true
	case "READCONTROL":
		return RightReadControl, true
	case "WRITEDAC":
		return RightWriteDAC, true
	case "WRITEOWNER":
		return RightWriteOwner, true
	case "SYNCHRONIZE":
		return RightSynchronize, true
	case "ACCESSSYSTEMSECURITY":
		return RightAccessSystemSecurity, true
	case "MAXIMUMALLOWED":
		return RightMaximumAllowed, true
	case "GENERICALL":
		return RightGenericAll, true
	case "GENERICEXECUTE":
		return RightGenericExecute, true
	case "GENERICWRITE":
		return RightGenericWrite, true
	case "GENERICREAD":
		return RightGenericRead, true
	default:
		return 0, false
	}
}

// ACETypeName returns the canonical [MS-DTYP] name for aceType.
func ACETypeName(aceType uint8) string {
	switch aceType {
	case ACETypeAccessAllowed:
		return "ACCESS_ALLOWED"
	case ACETypeAccessDenied:
		return "ACCESS_DENIED"
	case ACETypeSystemAudit:
		return "SYSTEM_AUDIT"
	case ACETypeSystemAlarm:
		return "SYSTEM_ALARM"
	case ACETypeAccessAllowedObject:
		return "ACCESS_ALLOWED_OBJECT"
	case ACETypeAccessDeniedObject:
		return "ACCESS_DENIED_OBJECT"
	case ACETypeSystemAuditObject:
		return "SYSTEM_AUDIT_OBJECT"
	case ACETypeSystemAlarmObject:
		return "SYSTEM_ALARM_OBJECT"
	case ACETypeAccessAllowedCallback:
		return "ACCESS_ALLOWED_CALLBACK"
	case ACETypeAccessDeniedCallback:
		return "ACCESS_DENIED_CALLBACK"
	case ACETypeAccessAllowedCallbackObject:
		return "ACCESS_ALLOWED_CALLBACK_OBJECT"
	case ACETypeAccessDeniedCallbackObject:
		return "ACCESS_DENIED_CALLBACK_OBJECT"
	case ACETypeSystemAuditCallback:
		return "SYSTEM_AUDIT_CALLBACK"
	case ACETypeSystemAuditCallbackObject:
		return "SYSTEM_AUDIT_CALLBACK_OBJECT"
	case ACETypeSystemMandatoryLabel:
		return "SYSTEM_MANDATORY_LABEL"
	default:
		return fmt.Sprintf("UNKNOWN_0x%02X", aceType)
	}
}

type aceFlagDef struct {
	bit  uint8
	name string
}

// FormatACEFlags returns the names of all [MS-DTYP] ACE header flags set in flags.
func FormatACEFlags(flags uint8) []string {
	if flags == 0 {
		return nil
	}
	table := [...]aceFlagDef{
		{ACEFlagObjectInherit, "OBJECT_INHERIT"},
		{ACEFlagContainerInherit, "CONTAINER_INHERIT"},
		{ACEFlagNoPropagateInherit, "NO_PROPAGATE_INHERIT"},
		{ACEFlagInheritOnly, "INHERIT_ONLY"},
		{ACEFlagInherited, "INHERITED"},
		{ACEFlagSuccessfulAccess, "SUCCESSFUL_ACCESS"},
		{ACEFlagFailedAccess, "FAILED_ACCESS"},
	}
	names := make([]string, 0, min(bits.OnesCount8(flags), len(table)))
	for _, entry := range table {
		if flags&entry.bit != 0 {
			names = append(names, entry.name)
		}
	}
	return names
}

// MaxDescriptorBytes bounds untrusted binary nTSecurityDescriptor blobs (1 MiB).
const MaxDescriptorBytes = 1 << 20

// Well-known [MS-ADA2] Active Directory schema GUIDs in Windows mixed-endian
// wire order.
//
//nolint:gochecknoglobals // Exported immutable AD schema GUID values.
var (
	// SchemaGUIDMember is the schemaIDGUID for the "member" attribute
	// (bf9679c0-0de6-11d0-a285-00aa003049e2).
	SchemaGUIDMember = memberSchemaGUID()
	// SchemaGUIDMembershipSet is the attributeSecurityGUID for the
	// "Membership-Property-Set" (bc0ac240-79a9-11d0-9020-00c04fc2d4cf).
	SchemaGUIDMembershipSet = membershipSetSchemaGUID()
)

// InspectMemberWriteRights decodes a bounded raw nTSecurityDescriptor blob and
// evaluates whether its DACL grants or denies WriteProperty on the AD "member"
// attribute (or its Membership-Property-Set) for trusteeSID.
func InspectMemberWriteRights(raw []byte, trusteeSID string) (bool, bool, bool, error) {
	if len(raw) == 0 || len(raw) > MaxDescriptorBytes {
		return false, false, false, fmt.Errorf("%w: security descriptor length %d out of bounds", ErrMalformed, len(raw))
	}
	sd, err := Decode(raw)
	if err != nil {
		return false, false, false, err
	}
	if sd.DACL == nil {
		return false, false, false, fmt.Errorf("%w: security descriptor has no DACL", ErrMalformed)
	}
	allow, deny, uncertain := InspectDACLRights(
		sd, trusteeSID, RightWriteProperty, memberSchemaGUID(), membershipSetSchemaGUID(),
	)
	return allow, deny, uncertain, nil
}

func memberSchemaGUID() GUID {
	return GUID{
		0xc0, 0x79, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11,
		0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49, 0xe2,
	}
}

func membershipSetSchemaGUID() GUID {
	return GUID{
		0x40, 0xc2, 0x0a, 0xbc, 0xa9, 0x79, 0xd0, 0x11,
		0x90, 0x20, 0x00, 0xc0, 0x4f, 0xc2, 0xd4, 0xcf,
	}
}

// InspectDACLRights evaluates sd.DACL for trusteeSID and rightMask (optionally
// scoped to one or more property or property-set objectGUIDs).
//
// Inherit-only ACEs are ignored. Standard and object ACEs matching trusteeSID
// and overlapping rightMask (or granting GenericAll / GenericWrite for
// WriteProperty / GenericRead for ReadProperty) set allow or deny. Callback
// ACEs (whose conditional expressions cannot be evaluated offline) and unknown
// ACE types mark uncertain=true. A NULL DACL (ControlDACLPresent set with
// DACL == nil) sets allow=true.
func InspectDACLRights(sd SecurityDescriptor, trusteeSID string, rightMask uint32, objectGUIDs ...GUID) (bool, bool, bool) {
	if sd.Control&ControlDACLPresent != 0 && sd.DACL == nil {
		return true, false, false
	}
	if sd.DACL == nil || trusteeSID == "" || rightMask == 0 {
		return false, false, false
	}
	targetSID, err := ParseSID(trusteeSID)
	if err != nil {
		return false, false, false
	}
	var allow, deny, uncertain bool
	for _, ace := range sd.DACL.ACEs {
		a, d, u := evalACEForTrustee(ace, targetSID, rightMask, objectGUIDs)
		allow = allow || a
		deny = deny || d
		uncertain = uncertain || u
	}
	return allow, deny, uncertain
}

func evalACEForTrustee(ace ACE, targetSID SID, rightMask uint32, objectGUIDs []GUID) (bool, bool, bool) {
	if ace.Flags&ACEFlagInheritOnly != 0 {
		return false, false, false
	}
	if len(ace.RawBody) > 0 || (!isStandardACEType(ace.Type) && !isObjectACEType(ace.Type)) {
		return false, false, true
	}
	if !sidEqual(ace.SID, targetSID) ||
		!aceMaskMatches(ace.AccessMask, rightMask) ||
		!aceObjectMatches(ace, objectGUIDs) {
		return false, false, false
	}
	if isCallbackACE(ace.Type) {
		return false, false, true
	}
	return isAllowACEType(ace.Type), IsDenyACEType(ace.Type), false
}

func sidEqual(a, b SID) bool {
	return a.Revision == b.Revision &&
		a.IdentifierAuthority == b.IdentifierAuthority &&
		slices.Equal(a.SubAuthorities, b.SubAuthorities)
}

func aceMaskMatches(aceMask, targetMask uint32) bool {
	if aceMask&targetMask != 0 {
		return true
	}
	if aceMask&RightGenericAll != 0 {
		return true
	}
	if aceMask&RightGenericWrite != 0 && targetMask&(RightWriteProperty|RightSelfWrite) != 0 {
		return true
	}
	if aceMask&RightGenericRead != 0 && targetMask&(RightReadProperty|RightListChildren|RightListObject|RightReadControl) != 0 {
		return true
	}
	return false
}

func aceObjectMatches(ace ACE, targetGUIDs []GUID) bool {
	if !ace.HasObjectFields || ace.ObjectType == nil {
		return true
	}
	if len(targetGUIDs) == 0 {
		return true
	}
	return slices.Contains(targetGUIDs, *ace.ObjectType)
}
