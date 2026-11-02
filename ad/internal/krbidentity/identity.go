// Package krbidentity shares nonsecret Kerberos identity constraint validation.
package krbidentity

import (
	"fmt"
	"strings"
)

func Normalize(principal, realm string) (string, string, error) {
	realm = strings.ToUpper(realm)
	if principal != "" {
		if len(principal) > 1024 || strings.ContainsAny(principal, "\\\x00\r\n\t ") {
			return "", "", fmt.Errorf("invalid Kerberos principal")
		}
		if separator := strings.LastIndex(principal, "@"); separator >= 0 {
			supplied := strings.ToUpper(principal[separator+1:])
			if supplied == "" || (realm != "" && realm != supplied) {
				return "", "", fmt.Errorf("principal and configured realm disagree")
			}
			principal, realm = principal[:separator], supplied
		}
		if principal == "" || strings.Contains(principal, "@") {
			return "", "", fmt.Errorf("invalid Kerberos principal")
		}
		for _, component := range strings.Split(principal, "/") {
			if component == "" {
				return "", "", fmt.Errorf("empty Kerberos principal component")
			}
		}
		if realm == "" {
			return "", "", fmt.Errorf("explicit principal requires a realm")
		}
	}
	if len(realm) > 254 {
		return "", "", fmt.Errorf("invalid Kerberos realm")
	}
	for _, character := range realm {
		if character < '!' || character > '~' || strings.ContainsRune(`/\@:`, character) {
			return "", "", fmt.Errorf("invalid Kerberos realm")
		}
	}
	return principal, realm, nil
}

func LDAPService(host, realm string) (string, error) {
	if host == "" || strings.ContainsAny(host, "/@\\\x00\r\n\t ") {
		return "", fmt.Errorf("exact LDAP hostname required")
	}
	spn := "ldap/" + strings.TrimSuffix(host, ".")
	if realm != "" {
		spn += "@" + realm
	}
	return spn, nil
}
