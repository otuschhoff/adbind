package ldapread

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

// SearchBounded bypasses projection caches and joins the asynchronous response
// producer even when a budget violation cancels consumption early.
func SearchBounded(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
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
	bytes, values := 0, 0
	for response.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry := response.Entry(); entry != nil {
			bytes += len(entry.DN) + 32
			for _, attr := range entry.Attributes {
				if attr == nil {
					return nil, ErrMalformed
				}
				bytes += len(attr.Name) + 16
				for _, value := range attr.ByteValues {
					bytes += len(value) + 8
					values++
				}
				if len(attr.ByteValues) == 0 {
					for _, value := range attr.Values {
						bytes += len(value) + 8
						values++
					}
				}
			}
			if bytes > maxBytes || values > 8192 || len(entry.Attributes) > 128 || request.SizeLimit > 0 && len(result.Entries) >= request.SizeLimit {
				return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("bounded LDAP result budget exceeded"))
			}
			result.Entries = append(result.Entries, entry)
		}
		if response.Referral() != "" {
			return nil, ldap.NewError(ldap.LDAPResultUnwillingToPerform, errors.New("LDAP referrals are not followed by the proxy"))
		}
		for _, control := range response.Controls() {
			page, ok := control.(*ldap.ControlPaging)
			if !ok || page == nil {
				return nil, ldap.NewError(ldap.LDAPResultUnavailableCriticalExtension, fmt.Errorf("%w: malformed or unsupported upstream paging receipt", ErrMalformed))
			}
			if len(result.Controls) != 0 {
				return nil, ldap.NewError(ldap.LDAPResultUnavailableCriticalExtension, errors.New("duplicate upstream paging receipt"))
			}
			if len(page.Cookie) > 4096 {
				return nil, ldap.NewError(ldap.LDAPResultUnavailableCriticalExtension, errors.New("oversized upstream paging cookie"))
			}
			bytes += len(page.Cookie) + 32
			if bytes > maxBytes {
				return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("bounded LDAP control budget exceeded"))
			}
			result.Controls = append(result.Controls, control)
		}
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
