package schema

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxLDAPAttrNameLen   = 128
	maxSAMAccountNameLen = 256
	maxGroupNameRunes    = 64
)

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

// ValidSAMAccountName reports whether name is a safe, unqualified Active
// Directory sAMAccountName (1..256 bytes, valid UTF-8, no surrounding
// whitespace, no \, /, @, control, or Unicode format characters).
func ValidSAMAccountName(name string) bool {
	return name != "" && len(name) <= maxSAMAccountNameLen && utf8.ValidString(name) &&
		strings.TrimSpace(name) == name && !strings.ContainsAny(name, `\/@`) &&
		strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

// ValidGroupName reports whether name is a valid Active Directory group
// cn/sAMAccountName (1..64 runes, valid UTF-8, no surrounding whitespace, and
// free of control/format runes or AD-disallowed characters /\[]":;|=+*?<>).
func ValidGroupName(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.TrimSpace(name) != name || utf8.RuneCountInString(name) > maxGroupNameRunes {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune(`/\[]":;|=+*?<>`, r) {
			return false
		}
	}
	return true
}
