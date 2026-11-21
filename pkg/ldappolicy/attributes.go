// Package ldappolicy validates and classifies LDAP attribute names.
package ldappolicy

import (
	"slices"
	"strings"
)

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
	parts := strings.Split(value, ".")
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

// SensitiveAttribute reports whether policy treats the base attribute as sensitive,
// ignoring case and any LDAP options.
func SensitiveAttribute(name string) bool {
	name = strings.ToLower(strings.SplitN(name, ";", 2)[0])
	if strings.HasPrefix(name, "mslaps-") && strings.Contains(name, "password") {
		return true
	}
	return slices.Contains([]string{
		"unicodepwd", "userpassword", "supplementalcredentials", "dbcspwd", "ntpwdhistory", "lmpwdhistory",
		"ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "mslaps-encrypteddsrmpassword",
		"mslaps-encryptedpasswordhistory", "msds-managedpassword", "msds-managedpasswordid",
		"msfve-recoverypassword", "msfve-keypackage", "ntsecuritydescriptor", "mspkiaccountcredentials",
	}, name)
}
