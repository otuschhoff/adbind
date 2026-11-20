package ldap

import "github.com/otuschhoff/adbind/ad/internal/ldapread"

type (
	ReadProfile  = ldapread.Profile
	PagingPolicy = ldapread.PagingPolicy
)

const (
	PagingAutomatic = ldapread.PagingAutomatic
	PagingUnpaged   = ldapread.PagingUnpaged
)

var ErrInvalidReadProfile = ldapread.ErrInvalidProfile

func DefaultReadProfile() ReadProfile { return ldapread.DefaultProfile() }

func ValidateReadProfile(profile ReadProfile) (ReadProfile, error) {
	return ldapread.NormalizeProfile(profile)
}

func (client *Client) ReadProfile() ReadProfile { return client.options.ReadProfile }
