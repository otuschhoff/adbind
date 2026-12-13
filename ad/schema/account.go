package schema

import "strings"

const (
	// AttrObjectClass names the directory object class attribute.
	AttrObjectClass = "objectClass"
	// AttrSAMAccountName names the account's legacy logon name.
	AttrSAMAccountName = "sAMAccountName"
	// AttrObjectGUID names the binary directory object identifier.
	AttrObjectGUID = "objectGUID"
	// AttrObjectSID names the binary security identifier of a security principal.
	AttrObjectSID = "objectSid"
	// AttrUserAccountControl names the account-control bit flags.
	AttrUserAccountControl = "userAccountControl"
	// AttrMember names a group's member distinguished names.
	AttrMember = "member"
	// AttrMemberOf names the back-linked group distinguished names for a principal.
	AttrMemberOf = "memberOf"
	// AttrUIDNumber names the RFC 2307 POSIX user identifier attribute.
	AttrUIDNumber = "uidNumber"
	// AttrGIDNumber names the RFC 2307 POSIX group identifier attribute.
	AttrGIDNumber = "gidNumber"
)

// IsLinkAttribute reports whether name is a well-known Active Directory
// DN-valued forward or back-link attribute (case-insensitive).
func IsLinkAttribute(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "member", "memberof", "managedby", "msexchcomanagedobjectsbl", "manager", "directreports":
		return true
	default:
		return false
	}
}
