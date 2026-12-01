// Package serviceport defines the daemon's standard directory service ports.
package serviceport

import "strconv"

// Standard service port numbers, not a policy for accepting alternate ports.
const (
	DNS      = 53
	Kerberos = 88
	LDAP     = 389
	LDAPS    = 636
)

//nolint:gochecknoglobals // Cache the fixed port strings to avoid repeated formatting on endpoint joins.
var (
	ldapText  = strconv.Itoa(LDAP)
	ldapsText = strconv.Itoa(LDAPS)
)

// LDAPText returns the default LDAP port for host-port joins.
func LDAPText() string { return ldapText }

// LDAPSText returns the default LDAPS port for host-port joins.
func LDAPSText() string { return ldapsText }
