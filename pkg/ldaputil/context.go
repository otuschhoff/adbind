package ldaputil

import (
	"context"

	"github.com/go-ldap/ldap/v3"

	core "github.com/otuschhoff/adbind/ad/compat/ldapread"
)

// OperationTimeout is the default search response budget.
const OperationTimeout = core.OperationTimeout

// AsyncSearcher starts an LDAP response producer.
type AsyncSearcher = core.AsyncSearcher

// SearchContext runs an LDAP search within the default response budget.
func SearchContext(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return core.SearchContext(ctx, conn, request) //nolint:wrapcheck // Preserve the original LDAP or context error across the compatibility boundary.
}
