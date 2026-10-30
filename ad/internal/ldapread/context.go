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
	ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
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
	result := &ldap.SearchResult{}
	for response.Next() {
		if entry := response.Entry(); entry != nil {
			result.Entries = append(result.Entries, entry)
		}
		if referral := response.Referral(); referral != "" {
			result.Referrals = append(result.Referrals, referral)
		}
		result.Controls = append(result.Controls, response.Controls()...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := response.Err(); err != nil {
		return nil, err
	}
	if err := searchConnectionError(conn); err != nil {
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
