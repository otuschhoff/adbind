package ldaputil

import (
	"context"
	"errors"
	"fmt"
	"time"

	sdkldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

// OperationTimeout is the default search response budget.
const OperationTimeout = 5 * time.Second

// AsyncSearcher starts an LDAP response producer.
type AsyncSearcher interface {
	SearchAsync(context.Context, *ldap.SearchRequest, int) ldap.Response
}

// SearchContext runs an LDAP search within the default response budget.
func SearchContext(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return searchWithTimeout(ctx, conn, request, OperationTimeout, 0)
}

// SearchWithTimeout reads from a borrowed connection without changing its timeout.
func SearchWithTimeout(
	ctx context.Context,
	conn AsyncSearcher,
	request *ldap.SearchRequest,
	timeout time.Duration,
) (*ldap.SearchResult, error) {
	var limit int
	if request != nil && request.EnforceSizeLimit {
		limit = request.SizeLimit
	}
	result, err := searchWithTimeout(ctx, conn, request, timeout, limit)
	if err != nil {
		return nil, fmt.Errorf("read ldap search response: %w", err)
	}
	return result, nil
}

func searchWithTimeout(
	ctx context.Context,
	conn AsyncSearcher,
	request *ldap.SearchRequest,
	timeout time.Duration,
	limit int,
) (*ldap.SearchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original cancellation sentinel.
	}
	if conn == nil {
		return nil, ldapResultError(ldap.ErrorNetwork, errors.New("LDAP search connection is required"))
	}
	if request == nil {
		return nil, missingSearchRequest()
	}
	response := conn.SearchAsync(ctx, request, 0)
	if response == nil {
		return nil, sdkldap.ErrMalformed
	}
	defer cancelAndDrain(cancel, response)
	result, err := collectSearchResponse(response, limit)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, cancelErr //nolint:wrapcheck // Preserve the original cancellation sentinel.
	}
	if err != nil {
		return nil, err
	}
	if err := searchConnectionError(conn); err != nil {
		return nil, err
	}
	return result, nil
}

func cancelAndDrain(cancel context.CancelFunc, response ldap.Response) {
	cancel()
	for response.Next() {
	}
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
		return nil, err //nolint:wrapcheck // Preserve the original producer error.
	}
	return result, nil
}

func searchConnectionError(conn AsyncSearcher) error {
	if state, ok := conn.(interface{ IsClosing() bool }); ok && state.IsClosing() {
		return ldapResultError(ldap.ErrorNetwork, errors.New("LDAP session closed before complete search selection"))
	}
	return nil
}

func missingSearchRequest() error {
	return ldapResultError(ldap.LDAPResultProtocolError, errors.New("LDAP search request is required"))
}
