package ldapread

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/otuschhoff/ldap/v3"
)

const (
	maxPagingCookieBytes = 4096
	baseObjectSizeLimit  = 2
)

// ErrMalformed indicates an invalid search request or response.
var ErrMalformed = errors.New("malformed LDAP search result")

// ErrReferralRejected identifies local refusal, not a server LDAP result code.
var ErrReferralRejected = errors.New("SDK rejected LDAP referral; referrals are not followed")

// PagingOptions configures managed paging and complete-result budgets.
type PagingOptions struct {
	PageSize, MaxEntries, MaxBytes int
	Strict                         bool
	Unpaged                        bool
	RejectPagingControls           bool
	CountControlBytes              bool
}

// Paging collects a complete search without exposing partial results on failure.
func Paging(ctx context.Context, search func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error), searchRequest *ldap.SearchRequest, options PagingOptions) ([]*ldap.Entry, error) {
	if ctx == nil || search == nil {
		return nil, errors.New("LDAP paging requires context and search function")
	}
	if searchRequest == nil {
		return nil, ErrMalformed
	}
	if options.Strict && ((!options.Unpaged && options.PageSize <= 0) || options.MaxEntries <= 0 || options.MaxBytes <= 0) {
		return nil, errors.New("strict complete paging requires positive page, record and byte bounds")
	}
	request := *searchRequest
	baseObject := options.Strict && request.Scope == ldap.ScopeBaseObject
	if baseObject && (request.SizeLimit == 0 || request.SizeLimit > baseObjectSizeLimit) {
		request.SizeLimit = baseObjectSizeLimit
	}
	pagingControl, _, err := preparePaging(&request, options, baseObject)
	if err != nil {
		return nil, err
	}
	budget := &pageBudget{options: options, baseObject: baseObject}
	return collectPages(ctx, search, &request, pagingControl, budget)
}

const maxInitialPagePrealloc = 4096

func collectPages(ctx context.Context, search func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error), request *ldap.SearchRequest, pagingControl *ldap.ControlPaging, budget *pageBudget) ([]*ldap.Entry, error) {
	options := budget.options
	var entries []*ldap.Entry
	if pagingControl != nil {
		// The wire page size is not a reason to reserve gigabytes up front.
		entries = make([]*ldap.Entry, 0, min(options.PageSize, maxInitialPagePrealloc))
	}
	cookies := make(map[[sha256.Size]byte]bool)
	for {
		result, err := fetchPage(ctx, search, request)
		if err != nil {
			return nil, err
		}
		if budgetErr := budget.account(result, len(entries)); budgetErr != nil {
			return nil, budgetErr
		}
		if pagingControl == nil {
			return unpagedEntries(result, options.Strict, budget.baseObject)
		}
		cookie, err := nextPageCookie(result, options, cookies)
		if err != nil {
			return nil, err
		}
		entries = append(entries, result.Entries...)
		if len(cookie) == 0 {
			return entries, nil
		}
		pagingControl.SetCookie(slices.Clone(cookie))
	}
}

func preparePaging(request *ldap.SearchRequest, options PagingOptions, baseObject bool) (*ldap.ControlPaging, bool, error) {
	if options.PageSize <= 0 && !options.Strict {
		return nil, false, nil
	}
	callerControls := request.Controls
	request.Controls = make([]ldap.Control, 0, len(callerControls)+1)
	for _, control := range callerControls {
		if isNilControl(control) {
			return nil, false, ErrMalformed
		}
		if control.GetControlType() != ldap.ControlTypePaging {
			request.Controls = append(request.Controls, control)
			continue
		}
		if options.RejectPagingControls {
			return nil, false, errors.New("caller paging controls conflict with managed paging policy")
		}
	}
	if baseObject || options.Unpaged {
		return nil, false, nil
	}
	pageSize := options.PageSize
	if pageSize <= 0 || int64(pageSize) > math.MaxUint32 {
		return nil, false, errors.New("LDAP page size is outside the uint32 range")
	}
	paging := ldap.NewControlPaging(uint32(pageSize))
	request.Controls = append(request.Controls, paging)
	return paging, true, nil
}

func fetchPage(ctx context.Context, search func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error), request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Callers receive the exact context sentinel.
	}
	result, err := search(ctx, request)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, cancelErr //nolint:wrapcheck // Cancellation wins over a concurrent search error.
	}
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, ErrMalformed
	}
	return result, nil
}

type pageBudget struct {
	options    PagingOptions
	baseObject bool
	bytes      int
}

func (budget *pageBudget) account(result *ldap.SearchResult, entriesSoFar int) error {
	if len(result.Referrals) != 0 {
		return ErrReferralRejected
	}
	if budget.baseObject && len(result.Entries) > 1 {
		return fmt.Errorf("%w: base-object search returned multiple entries", ErrMalformed)
	}
	for _, entry := range result.Entries {
		if err := budget.accountEntry(entry); err != nil {
			return err
		}
	}
	if budget.options.CountControlBytes {
		if err := budget.accountControls(result.Controls); err != nil {
			return err
		}
	}
	if budget.options.MaxEntries > 0 && len(result.Entries) > budget.options.MaxEntries-entriesSoFar {
		return searchBudgetError("complete inventory exceeds record budget")
	}
	return nil
}

func (budget *pageBudget) accountEntry(entry *ldap.Entry) error {
	if entry == nil {
		return ErrMalformed
	}
	if budget.options.MaxEntries <= 0 {
		return nil
	}
	size, err := entryBytes(entry)
	if err != nil {
		return err
	}
	if size > budget.options.MaxBytes-budget.bytes {
		return searchBudgetError("complete inventory exceeds byte budget")
	}
	budget.bytes += size
	return nil
}

func (budget *pageBudget) accountControls(controls []ldap.Control) error {
	for _, control := range controls {
		page, ok := control.(*ldap.ControlPaging)
		if !ok || page == nil {
			return fmt.Errorf("%w: unsupported response control", ErrMalformed)
		}
		size := len(page.Cookie) + boundedControlOverhead
		if size > budget.options.MaxBytes-budget.bytes {
			return searchBudgetError("complete inventory exceeds control byte budget")
		}
		budget.bytes += size
	}
	return nil
}

func unpagedEntries(result *ldap.SearchResult, strict, baseObject bool) ([]*ldap.Entry, error) {
	if len(result.Controls) == 0 || !strict {
		return result.Entries, nil
	}
	if !baseObject {
		return nil, fmt.Errorf("%w: unpaged search returned unexpected control", ErrMalformed)
	}
	page, ok := result.Controls[0].(*ldap.ControlPaging)
	if !ok || page == nil || len(result.Controls) != 1 {
		return nil, fmt.Errorf("%w: invalid base-object search control", ErrMalformed)
	}
	if len(page.Cookie) != 0 {
		return nil, fmt.Errorf("%w: base-object search returned paging progress", ErrMalformed)
	}
	return result.Entries, nil
}

func nextPageCookie(result *ldap.SearchResult, options PagingOptions, cookies map[[sha256.Size]byte]bool) ([]byte, error) {
	if options.Strict {
		if err := validateStrictReceipt(result, options.PageSize); err != nil {
			return nil, err
		}
		return receiptCookie(result.Controls[0], len(result.Entries), true, cookies)
	}
	for _, control := range result.Controls {
		if isNilControl(control) {
			return nil, malformedPagingReceipt()
		}
		if control.GetControlType() == ldap.ControlTypePaging {
			return receiptCookie(control, len(result.Entries), false, cookies)
		}
	}
	return nil, nil
}

func validateStrictReceipt(result *ldap.SearchResult, pageSize int) error {
	switch {
	case len(result.Entries) > pageSize:
		return errors.New("complete LDAP search returned an oversized page")
	case len(result.Controls) == 0:
		return errors.New("complete LDAP search omitted paging receipt")
	case len(result.Controls) > 1:
		return errors.New("complete LDAP search returned duplicate or unexpected paging receipts")
	case isNilControl(result.Controls[0]), result.Controls[0].GetControlType() != ldap.ControlTypePaging:
		return malformedPagingReceipt()
	}
	return nil
}

func receiptCookie(control ldap.Control, entryCount int, strict bool, cookies map[[sha256.Size]byte]bool) ([]byte, error) {
	page, ok := control.(*ldap.ControlPaging)
	if !ok || page == nil {
		return nil, malformedPagingReceipt()
	}
	if !strict || len(page.Cookie) == 0 {
		return page.Cookie, nil
	}
	if len(page.Cookie) > maxPagingCookieBytes {
		return nil, errors.New("complete LDAP search has an oversized paging cookie")
	}
	hash := sha256.Sum256(page.Cookie)
	if entryCount == 0 || cookies[hash] {
		return nil, errors.New("complete LDAP search returned invalid or repeated paging progress")
	}
	cookies[hash] = true
	return page.Cookie, nil
}

func malformedPagingReceipt() error {
	return fmt.Errorf("%w: complete LDAP search returned malformed paging receipt", ErrMalformed)
}
