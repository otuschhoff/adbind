// Package krbidentity shares nonsecret Kerberos identity constraint validation.
package krbidentity

import (
	"errors"
	"strings"
)

// Normalize separates and validates a Kerberos principal and its uppercased realm.
func Normalize(principal, realm string) (string, string, error) {
	realm = strings.ToUpper(realm)
	if principal != "" {
		var err error
		principal, realm, err = normalizePrincipal(principal, realm)
		if err != nil {
			return "", "", err
		}
	}
	const maxRealmLength = 254
	if len(realm) > maxRealmLength {
		return "", "", errors.New("invalid Kerberos realm")
	}
	for _, character := range realm {
		if character < '!' || character > '~' || strings.ContainsRune(`/\@:`, character) {
			return "", "", errors.New("invalid Kerberos realm")
		}
	}
	return principal, realm, nil
}

func normalizePrincipal(principal, realm string) (string, string, error) {
	if len(principal) > 1024 || strings.ContainsAny(principal, "\\\x00\r\n\t ") {
		return "", "", errors.New("invalid Kerberos principal")
	}
	if separator := strings.LastIndex(principal, "@"); separator >= 0 {
		supplied := strings.ToUpper(principal[separator+1:])
		if supplied == "" || (realm != "" && realm != supplied) {
			return "", "", errors.New("principal and configured realm disagree")
		}
		principal, realm = principal[:separator], supplied
	}
	if principal == "" || strings.Contains(principal, "@") {
		return "", "", errors.New("invalid Kerberos principal")
	}
	for component := range strings.SplitSeq(principal, "/") {
		if component == "" {
			return "", "", errors.New("empty Kerberos principal component")
		}
	}
	if realm == "" {
		return "", "", errors.New("explicit principal requires a realm")
	}
	return principal, realm, nil
}

// LDAPService builds a service principal for the supplied LDAP hostname and optional realm.
func LDAPService(host, realm string) (string, error) {
	if host == "" || strings.ContainsAny(host, "/@\\\x00\r\n\t ") {
		return "", errors.New("exact LDAP hostname required")
	}
	spn := "ldap/" + strings.TrimSuffix(host, ".")
	if realm != "" {
		spn += "@" + realm
	}
	return spn, nil
}
