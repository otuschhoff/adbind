package adclient

import adldap "github.com/otuschhoff/adbind/ad/ldap"

type (
	ReadProfile  = adldap.ReadProfile
	PagingPolicy = adldap.PagingPolicy
)

const (
	PagingAutomatic = adldap.PagingAutomatic
	PagingUnpaged   = adldap.PagingUnpaged
)

var ErrInvalidReadProfile = adldap.ErrInvalidReadProfile

func DefaultReadProfile() ReadProfile { return adldap.DefaultReadProfile() }

// ReadProfile returns the effective immutable profile without admission/I/O.
func (client *Client) ReadProfile() ReadProfile { return client.options.ReadProfile }

// WithReadProfile creates a separately closed lane borrowing the same routing,
// authentication, trust and hooks. It never changes the parent's queue/profile
// or grants permission. SDK-owned parent credentials must outlive the borrower.
func (client *Client) WithReadProfile(profile ReadProfile) (*Client, error) {
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return nil, ErrClosed
	}
	options := client.options
	options.ReadProfile = profile
	return New(options)
}
