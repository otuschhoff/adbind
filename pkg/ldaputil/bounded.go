package ldaputil

import (
	"context"

	"github.com/go-ldap/ldap/v3"

	core "github.com/otuschhoff/adbind/ad/compat/ldapread"
)

// SearchBounded runs an LDAP search with a bound on the response size.
func SearchBounded(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	return core.SearchBounded(ctx, conn, request, maxBytes) //nolint:wrapcheck // Preserve the original LDAP or context error across the compatibility boundary.
}
