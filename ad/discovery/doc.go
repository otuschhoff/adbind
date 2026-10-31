// Package discovery provides bounded instance-owned domain-controller discovery.
//
// New requires explicit DNS servers or a borrowed resolver and performs no I/O.
// Operations honor their caller context and share work only within the locator.
// Close cancels and joins owned operations; borrowed resources stay open.
// Site/Netlogon hints are unauthenticated routing information, not authorization.
// This leaf imports neither Kerberos nor LDAP; optional Netlogon is a separate
// package. See the module README for versioning and platform qualification.
package discovery
