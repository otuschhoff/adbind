// Package ldappolicy validates and classifies LDAP attribute names.
package ldappolicy

import "strings"

// AttributeName reports whether name is a lowercase ASCII descriptor, without LDAP options.
func AttributeName(name string) bool {
	for index, char := range name {
		if char >= 'a' && char <= 'z' {
			continue
		}
		if index > 0 && (char >= '0' && char <= '9' || char == '-') {
			continue
		}
		return false
	}
	return name != ""
}

// DNAttributeType accepts RFC 4514 descriptors and numeric OIDs.
func DNAttributeType(value string) bool {
	if AttributeName(strings.ToLower(value)) {
		return true
	}
	count := 0
	for part := range strings.SplitSeq(value, ".") {
		count++
		if part == "" || len(part) > 1 && part[0] == '0' {
			return false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return count >= 2
}

// SensitiveAttribute reports whether policy treats the base attribute as sensitive,
// ignoring case and any LDAP options.
func SensitiveAttribute(name string) bool {
	base, _, _ := strings.Cut(name, ";")
	base = strings.ToLower(base)
	if strings.HasPrefix(base, "mslaps-") && strings.Contains(base, "password") {
		return true
	}
	switch base {
	case "unicodepwd", "userpassword", "supplementalcredentials", "dbcspwd", "ntpwdhistory", "lmpwdhistory",
		"ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "mslaps-encrypteddsrmpassword",
		"mslaps-encryptedpasswordhistory", "msds-managedpassword", "msds-managedpasswordid",
		"msfve-recoverypassword", "msfve-keypackage", "ntsecuritydescriptor", "mspkiaccountcredentials":
		return true
	default:
		return false
	}
}
