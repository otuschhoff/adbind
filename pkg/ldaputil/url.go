// Package ldaputil provides helper utilities for LDAP connections.
package ldaputil

import "strings"

// NormalizeLDAPURL ensures the LDAP URL has a scheme, honoring TLS preference.
// If forceLDAP is true, prefers ldap:// even when useTLS is enabled.
func NormalizeLDAPURL(server string, useTLS bool, forceLDAP bool) string {
	if strings.HasPrefix(server, "ldap://") || strings.HasPrefix(server, "ldaps://") {
		return server
	}
	if useTLS && !forceLDAP {
		return "ldaps://" + server
	}
	return "ldap://" + server
}

// ExtractHostFromURL extracts the hostname from an LDAP URL.
// Example: "ldap://dc.example.com:389" -> "dc.example.com"
func ExtractHostFromURL(serverURL string) string {
	// Remove protocol prefix
	url := strings.TrimPrefix(serverURL, "ldap://")
	url = strings.TrimPrefix(url, "ldaps://")

	// Split on colon to remove port
	parts := strings.Split(url, ":")
	return parts[0]
}
