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
	return SearchBoundedObserved(ctx, conn, request, maxBytes, nil, nil)
}

// SearchBoundedObserved separates request admission from a complete LDAP reply.
// Local filter validation and early budget/referral rejection are not replies.
func SearchBoundedObserved(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, maxBytes int, started, replied func()) (*ldap.SearchResult, error) {
	return searchBounded(ctx, conn, request, maxBytes, nil, started, replied)
}

func SearchBoundedWithProfileObserved(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, profile Profile, started, replied func()) (*ldap.SearchResult, error) {
	return searchBounded(ctx, conn, request, profile.MaxBytes, &profile, started, replied)
}

func searchBounded(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, maxBytes int, profile *Profile, started, replied func()) (*ldap.SearchResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if request == nil {
		return nil, ldap.NewError(ldap.LDAPResultProtocolError, errors.New("LDAP search request is required"))
	}
	if started != nil && ctx.Err() == nil {
		if _, err := ldap.CompileFilter(request.Filter); err == nil {
			started()
		}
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
	bytes, values, references := 0, 0, 0
	maxAttributes, maxValues := 128, 8192
	if profile != nil {
		maxAttributes, maxValues = profile.MaxAttributes, profile.MaxValues
	}
	for response.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry := response.Entry(); entry != nil {
			before := bytes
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
			if profile != nil {
				size, err := entryBytes(entry)
				if err != nil {
					return nil, err
				}
				bytes = before + size
			}
			if bytes > maxBytes || values > maxValues || len(entry.Attributes) > maxAttributes ||
				request.SizeLimit > 0 && len(result.Entries) >= request.SizeLimit ||
				profile != nil && len(result.Entries) >= profile.MaxEntries {
				return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("bounded LDAP result budget exceeded"))
			}
			result.Entries = append(result.Entries, entry)
		}
		if response.Referral() != "" {
			if profile == nil || !profile.IgnoreSearchReferences {
				return nil, ldap.NewError(ldap.LDAPResultUnwillingToPerform, ErrReferralRejected)
			}
			references++
			if references > profile.MaxEntries {
				return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("bounded LDAP search-reference budget exceeded"))
			}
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
		var reply *ldap.Error
		if replied != nil && errors.As(err, &reply) && reply.ResultCode <= ldap.LDAPResultOther {
			replied()
		}
		return nil, err
	}
	if err := searchConnectionError(conn); err != nil {
		return nil, err
	}
	if replied != nil {
		replied()
	}
	return result, nil
}
