package adclient

import adldap "github.com/otuschhoff/adbind/ad/ldap"

type (
	// ReadProfile configures deadlines and policy for LDAP reads.
	ReadProfile = adldap.ReadProfile
	// PagingPolicy selects how LDAP search paging is handled.
	PagingPolicy = adldap.PagingPolicy
)

const (
	// PagingAutomatic lets the read engine manage paging.
	PagingAutomatic = adldap.PagingAutomatic
	// PagingUnpaged requests a search without paging.
	PagingUnpaged = adldap.PagingUnpaged
)

// ErrInvalidReadProfile indicates that a read profile failed validation.
var ErrInvalidReadProfile = adldap.ErrInvalidReadProfile

// DefaultReadProfile returns the default LDAP read policy and limits.
func DefaultReadProfile() ReadProfile { return adldap.DefaultReadProfile() }

// ReadProfile returns the effective immutable profile without admission/I/O.
func (client *Client) ReadProfile() ReadProfile {
	if client == nil {
		return DefaultReadProfile()
	}
	return client.options.ReadProfile
}

// WithReadProfile creates a separately closed lane borrowing the same routing,
// authentication, trust and hooks. It never changes the parent's queue/profile
// or grants permission. SDK-owned parent credentials must outlive the borrower.
func (client *Client) WithReadProfile(profile ReadProfile) (*Client, error) {
	if client == nil {
		return nil, ErrClosed
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return nil, ErrClosed
	}
	options := client.options
	options.ReadProfile = profile
	return New(options)
}
