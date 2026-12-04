package ldap

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/ad/internal/ldapread"
)

type (
	// SearchRequest describes an LDAP search, with SDK-managed paging.
	SearchRequest = ldapread.SearchRequest
	// SearchScope selects which entries relative to the base DN can match.
	SearchScope = ldapread.SearchScope
	// DerefAliases specifies when the server may dereference LDAP aliases.
	DerefAliases = ldapread.DerefAliases
	// SearchControl carries a critical or noncritical LDAP request control.
	SearchControl = ldapread.SearchControl
)

const (
	// ScopeBaseObject searches only the base entry.
	ScopeBaseObject = ldapread.ScopeBaseObject
	// ScopeSingleLevel searches only the immediate children.
	ScopeSingleLevel = ldapread.ScopeSingleLevel
	// ScopeWholeSubtree searches the base entry and all descendants.
	ScopeWholeSubtree = ldapread.ScopeWholeSubtree

	// NeverDerefAliases disables alias dereferencing (the default).
	NeverDerefAliases = ldapread.NeverDerefAliases
	// DerefInSearching dereferences aliases below the base.
	DerefInSearching = ldapread.DerefInSearching
	// DerefFindingBaseObj dereferences aliases when locating the base.
	DerefFindingBaseObj = ldapread.DerefFindingBaseObj
	// DerefAlways dereferences aliases both at and below the base.
	DerefAlways = ldapread.DerefAlways
)

// Query runs an SDK-owned request using the same read policy as Search.
func (client *Client) Query(ctx context.Context, request SearchRequest) ([]Entry, error) {
	wire, err := ldapread.WireSearchRequest(request)
	if err != nil {
		return nil, fmt.Errorf("prepare ldap query: %w", err)
	}
	return client.Search(ctx, wire)
}
