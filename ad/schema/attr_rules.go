package schema

import "strings"

const maxLDAPAttrNameLen = 128

// ValidAttributeName reports whether name is a syntactically valid RFC 4512
// LDAP attribute description short name (starts with ASCII letter, followed by
// ASCII letters, digits, or hyphens, up to 128 bytes).
func ValidAttributeName(name string) bool {
	if len(name) == 0 || len(name) > maxLDAPAttrNameLen {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

// IsProtectedAttribute reports whether an Active Directory attribute should
// never be edited via generic attribute-patch operations (system-managed
// read-only metadata, distinguishedName, unicodePwd, or nTSecurityDescriptor),
// returning a human-readable reason when protected.
func IsProtectedAttribute(name string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "objectguid":
		return "objectGUID is system-managed and cannot be modified", true
	case "objectsid":
		return "objectSid is system-managed and cannot be modified", true
	case "distinguishedname":
		return "distinguishedName cannot be modified directly", true
	case "whencreated":
		return "whenCreated is system-managed and read-only", true
	case "whenchanged":
		return "whenChanged is system-managed and read-only", true
	case "usncreated":
		return "uSNCreated is system-managed and read-only", true
	case "usnchanged":
		return "uSNChanged is system-managed and read-only", true
	case "unicodepwd":
		return "unicodePwd must be modified via dedicated password reset", true
	case "ntsecuritydescriptor":
		return "nTSecurityDescriptor must be modified via security descriptor ACL operations", true
	default:
		return "", false
	}
}
