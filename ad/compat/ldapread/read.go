// Package ldapread bridges application search facades to shared SDK mechanics.
package ldapread

import (
	"context"
	"fmt"
	"time"

	"github.com/go-ldap/ldap/v3"

	core "github.com/otuschhoff/adbind/ad/internal/ldapread"
)

// OperationTimeout is the default search response budget.
const OperationTimeout = core.OperationTimeout

type (
	// AsyncSearcher supplies asynchronous LDAP search operations.
	AsyncSearcher = core.AsyncSearcher
	// PagingOptions configures paged search limits.
	PagingOptions = core.PagingOptions
)

// Legacy LDAP search operations and malformed-response sentinel.
//
//nolint:gochecknoglobals // Preserve assignability of existing function-valued exports.
var (
	SearchContext = core.SearchContext
	SearchBounded = core.SearchBounded
	Paging        = core.Paging
	ErrMalformed  = core.ErrMalformed
)

// SearchWithTimeout runs one search with an explicit response wait budget.
func SearchWithTimeout(ctx context.Context, conn AsyncSearcher, req *ldap.SearchRequest, timeout time.Duration) (*ldap.SearchResult, error) {
	result, err := core.SearchWithTimeout(ctx, conn, req, timeout)
	if err != nil {
		return nil, fmt.Errorf("read ldap search response: %w", err)
	}
	return result, nil
}
