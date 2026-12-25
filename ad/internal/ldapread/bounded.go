// Package ldapread implements shared LDAP search and paging.
package ldapread

import (
	"context"
	"errors"
	"fmt"

	"github.com/otuschhoff/ldap/v3"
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

// SearchBoundedWithProfileObserved applies profile limits while observing admission and replies.
func SearchBoundedWithProfileObserved(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, profile Profile, started, replied func()) (*ldap.SearchResult, error) {
	return searchBounded(ctx, conn, request, profile.MaxBytes, &profile, started, replied)
}

func searchBounded(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, maxBytes int, profile *Profile, started, replied func()) (*ldap.SearchResult, error) {
	if ctx == nil || conn == nil {
		return nil, errors.New("bounded LDAP search requires non-nil context and connection")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if request == nil {
		return nil, missingSearchRequest()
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
	result, err := collectBounded(ctx, response, request.SizeLimit, maxBytes, profile)
	if err != nil {
		return nil, err
	}
	return finishBounded(conn, response, result, replied)
}

type boundedSearch struct {
	result                    ldap.SearchResult
	profile                   *Profile
	maxBytes, maxAttrs        int
	maxValues, sizeLimit      int
	bytes, values, references int
}

const (
	boundedEntryOverhead   = 32
	boundedAttrOverhead    = 16
	boundedValueOverhead   = 8
	boundedControlOverhead = 32
)

func collectBounded(ctx context.Context, response ldap.Response, sizeLimit, maxBytes int, profile *Profile) (*ldap.SearchResult, error) {
	search := boundedSearch{profile: profile, maxBytes: maxBytes, maxAttrs: defaultProfileMaxAttributes, maxValues: defaultProfileMaxValues, sizeLimit: sizeLimit}
	if profile != nil {
		search.maxAttrs, search.maxValues = profile.MaxAttributes, profile.MaxValues
	}
	for response.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err //nolint:wrapcheck // Keep the context sentinel unchanged.
		}
		if err := search.consume(response); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Cancellation takes precedence over the final LDAP reply.
	}
	return &search.result, nil
}

func (search *boundedSearch) consume(response ldap.Response) error {
	if entry := response.Entry(); entry != nil {
		if err := search.addEntry(entry); err != nil {
			return err
		}
	}
	if response.Referral() != "" {
		if err := search.addReference(); err != nil {
			return err
		}
	}
	for _, control := range response.Controls() {
		if err := search.addControl(control); err != nil {
			return err
		}
	}
	return nil
}

func boundedEntrySize(entry *ldap.Entry) (int, int, error) {
	size := len(entry.DN) + boundedEntryOverhead
	var values int
	for _, attr := range entry.Attributes {
		if attr == nil {
			return 0, 0, ErrMalformed
		}
		size += len(attr.Name) + boundedAttrOverhead
		for _, value := range attr.ByteValues {
			size += len(value) + boundedValueOverhead
		}
		if len(attr.ByteValues) != 0 {
			values += len(attr.ByteValues)
			continue
		}
		for _, value := range attr.Values {
			size += len(value) + boundedValueOverhead
		}
		values += len(attr.Values)
	}
	return size, values, nil
}

func (search *boundedSearch) addEntry(entry *ldap.Entry) error {
	var (
		size, values int
		err          error
	)
	// Walk attributes and values once using the active accounting model.
	if search.profile != nil {
		size, values, err = entryBytesAndValues(entry)
	} else {
		size, values, err = boundedEntrySize(entry)
	}
	if err != nil {
		return err
	}
	search.bytes += size
	search.values += values
	count := len(search.result.Entries)
	if search.bytes > search.maxBytes || search.values > search.maxValues || len(entry.Attributes) > search.maxAttrs ||
		search.sizeLimit > 0 && count >= search.sizeLimit ||
		search.profile != nil && count >= search.profile.MaxEntries {
		return searchBudgetError("bounded LDAP result budget exceeded")
	}
	search.result.Entries = append(search.result.Entries, entry)
	return nil
}

func (search *boundedSearch) addReference() error {
	if search.profile == nil || !search.profile.IgnoreSearchReferences {
		return searchLDAPError(ldap.LDAPResultUnwillingToPerform, ErrReferralRejected)
	}
	search.references++
	if search.references > search.profile.MaxEntries {
		return searchBudgetError("bounded LDAP search-reference budget exceeded")
	}
	return nil
}

func (search *boundedSearch) addControl(control ldap.Control) error {
	page, ok := control.(*ldap.ControlPaging)
	if !ok || page == nil {
		return searchLDAPError(ldap.LDAPResultUnavailableCriticalExtension, fmt.Errorf("%w: malformed or unsupported upstream paging receipt", ErrMalformed))
	}
	if len(search.result.Controls) != 0 {
		return searchLDAPError(ldap.LDAPResultUnavailableCriticalExtension, errors.New("duplicate upstream paging receipt"))
	}
	if len(page.Cookie) > maxPagingCookieBytes {
		return searchLDAPError(ldap.LDAPResultUnavailableCriticalExtension, errors.New("oversized upstream paging cookie"))
	}
	search.bytes += len(page.Cookie) + boundedControlOverhead
	if search.bytes > search.maxBytes {
		return searchBudgetError("bounded LDAP control budget exceeded")
	}
	search.result.Controls = append(search.result.Controls, control)
	return nil
}

func finishBounded(conn AsyncSearcher, response ldap.Response, result *ldap.SearchResult, replied func()) (*ldap.SearchResult, error) {
	if err := response.Err(); err != nil {
		var reply *ldap.Error
		if replied != nil && errors.As(err, &reply) && reply.ResultCode <= ldap.LDAPResultOther {
			replied()
		}
		return nil, err //nolint:wrapcheck // Keep the original LDAP reply or producer error.
	}
	if err := searchConnectionError(conn); err != nil {
		return nil, err
	}
	if replied != nil {
		replied()
	}
	return result, nil
}
