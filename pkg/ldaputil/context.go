package ldaputil

import (
	"context"

	"github.com/go-ldap/ldap/v3"

	core "github.com/otuschhoff/adbind/ad/compat/ldapread"
)

const OperationTimeout = core.OperationTimeout

type AsyncSearcher = core.AsyncSearcher

func SearchContext(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return core.SearchContext(ctx, conn, request)
}
