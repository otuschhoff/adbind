package ldapread

import (
	"context"
	"errors"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const OperationTimeout = 5 * time.Second

type AsyncSearcher interface {
	SearchAsync(context.Context, *ldap.SearchRequest, int) ldap.Response
}

func SearchContext(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return searchWithTimeout(ctx, conn, request, OperationTimeout, 0)
}

// SearchWithTimeout applies an explicit operation budget without changing the
// borrowed connection's timeout. It preserves the legacy client-side size limit.
func SearchWithTimeout(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, timeout time.Duration) (*ldap.SearchResult, error) {
	var limit int
	if request != nil && request.EnforceSizeLimit {
		limit = request.SizeLimit
	}
	return searchWithTimeout(ctx, conn, request, timeout, limit)
}

func searchWithTimeout(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, timeout time.Duration, limit int) (*ldap.SearchResult, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if request == nil {
		return nil, ldap.NewError(ldap.LDAPResultProtocolError, errors.New("LDAP search request is required"))
	}
	response := conn.SearchAsync(ctx, request, 0)
	if response == nil {
		return nil, ErrMalformed
	}
	defer func() {
		cancel()
		for response.Next() {
		}
	}()
	result, err := collectSearchResponse(response, limit)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, cancelErr //nolint:wrapcheck // Existing callers compare the context sentinel directly.
	}
	if err != nil {
		return nil, err
	}
	if err := searchConnectionError(conn); err != nil {
		return nil, err
	}
	return result, nil
}

func collectSearchResponse(response ldap.Response, limit int) (*ldap.SearchResult, error) {
	result := &ldap.SearchResult{}
	for response.Next() {
		if entry := response.Entry(); entry != nil {
			if limit > 0 && len(result.Entries) >= limit {
				return nil, ldap.ErrSizeLimitExceeded
			}
			result.Entries = append(result.Entries, entry)
		}
		if referral := response.Referral(); referral != "" {
			result.Referrals = append(result.Referrals, referral)
		}
		result.Controls = append(result.Controls, response.Controls()...)
	}
	if err := response.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func searchConnectionError(conn AsyncSearcher) error {
	if state, ok := conn.(interface{ IsClosing() bool }); ok && state.IsClosing() {
		return ldap.NewError(ldap.ErrorNetwork, errors.New("LDAP session closed before complete search selection"))
	}
	return nil
}
