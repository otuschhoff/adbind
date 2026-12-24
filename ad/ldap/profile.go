package ldap

import "github.com/otuschhoff/adbind/ad/internal/ldapread"

type (
	// ReadProfile bounds a complete LDAP read.
	ReadProfile = ldapread.Profile
	// PagingPolicy selects whether complete reads use managed paging.
	PagingPolicy = ldapread.PagingPolicy
)

const (
	// PagingAutomatic requests paging for searches that can return multiple entries.
	PagingAutomatic = ldapread.PagingAutomatic
	// PagingUnpaged requires a complete result without requesting paging.
	PagingUnpaged = ldapread.PagingUnpaged
)

// ErrInvalidReadProfile indicates an unsupported policy or out-of-range bound.
var ErrInvalidReadProfile = ldapread.ErrInvalidProfile

// DefaultReadProfile returns finite default bounds for complete reads.
func DefaultReadProfile() ReadProfile { return ldapread.DefaultProfile() }

// ValidateReadProfile fills default bounds and validates the resulting policy.
func ValidateReadProfile(profile ReadProfile) (ReadProfile, error) {
	return ldapread.NormalizeProfile(profile) //nolint:wrapcheck // Preserve shared profile validation errors.
}

// ReadProfile returns the client's effective read policy.
func (client *Client) ReadProfile() ReadProfile {
	if client == nil {
		return DefaultReadProfile()
	}
	return client.options.ReadProfile
}
