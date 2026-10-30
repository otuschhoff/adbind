// Package ldapread bridges application search facades to shared SDK mechanics.
package ldapread

import core "github.com/otuschhoff/adbind/ad/internal/ldapread"

const OperationTimeout = core.OperationTimeout

type AsyncSearcher = core.AsyncSearcher
type PagingOptions = core.PagingOptions

var (
	SearchContext = core.SearchContext
	SearchBounded = core.SearchBounded
	Paging        = core.Paging
	ErrMalformed  = core.ErrMalformed
)
