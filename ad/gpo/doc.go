// Package gpo lists, fetches, parses, and modifies Active Directory Group
// Policy Objects (groupPolicyContainer objects in LDAP and policy files in
// SYSVOL).
//
// LDAP operations accept [directory.Querier] and [directory.Mutator] so they
// work directly with *adclient.Client, *adclient.RaceClient, and *adldap.Client.
// SYSVOL operations accept a caller-supplied [FileStore] (for example backed
// by SMB, [FSStore] over an [io/fs.FS], or a Git snapshot) so this package
// adds no third-party transport dependencies.
//
// For a turnkey Kerberos-authenticated SMB2/3 [FileStore] and a minimal-config
// high-level client that discovers the domain and Domain Controller
// automatically from an *adclient.Client, use the sibling subpackage
// [github.com/otuschhoff/adbind/ad/gpo/smb].
package gpo

import "errors"

var (
	// ErrInvalidGUID indicates a malformed Group Policy Object GUID.
	ErrInvalidGUID = errors.New("invalid GPO GUID")
	// ErrInvalidPath indicates an invalid or unsafe SYSVOL domain or relative path.
	ErrInvalidPath = errors.New("invalid SYSVOL path")
	// ErrMalformed indicates malformed GPO LDAP or SYSVOL data.
	ErrMalformed = errors.New("malformed GPO data")
)
