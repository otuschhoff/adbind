package ldapquery

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"

	sdkldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

const (
	baseObjectProbeSizeLimit   = 2
	maxInitialPagedEntryCap    = 4096
	maxPagingCookieBytes       = 4096
	inventoryEntryOverhead     = 128
	inventoryAttributeOverhead = 96
	inventoryValueOverhead     = 32
)

// collectPages manages daemon inventory paging on an already selected searcher.
// It returns no partial rows, including when a later page fails.
func (qe *QueryExecutor) collectPages(ctx context.Context, original *ldap.SearchRequest) ([]*ldap.Entry, error) {
	if original == nil {
		return nil, sdkldap.ErrMalformed
	}
	strict := qe.strictPaging
	if strict && (qe.pageSize <= 0 || qe.maxEntries <= 0 || qe.maxBytes <= 0) {
		return nil, errors.New("strict complete paging requires positive page, record and byte bounds")
	}
	request := *original
	baseObject := strict && request.Scope == ldap.ScopeBaseObject
	if baseObject && (request.SizeLimit == 0 || request.SizeLimit > baseObjectProbeSizeLimit) {
		request.SizeLimit = baseObjectProbeSizeLimit
	}
	paging, err := qe.preparePaging(&request, baseObject)
	if err != nil {
		return nil, err
	}
	return qe.readPages(ctx, &request, paging, baseObject)
}

func (qe *QueryExecutor) readPages(
	ctx context.Context,
	request *ldap.SearchRequest,
	paging *ldap.ControlPaging,
	baseObject bool,
) ([]*ldap.Entry, error) {
	var entries []*ldap.Entry
	if paging != nil {
		entries = make([]*ldap.Entry, 0, min(qe.pageSize, maxInitialPagedEntryCap))
	}
	cookies := make(map[[sha256.Size]byte]bool)
	var usedBytes int
	for {
		result, err := qe.fetchPage(ctx, request)
		if err != nil {
			return nil, err
		}
		if budgetErr := qe.accountPage(result, baseObject, len(entries), &usedBytes); budgetErr != nil {
			return nil, budgetErr
		}
		if paging == nil {
			return unpagedEntries(result, baseObject)
		}
		cookie, err := qe.nextCookie(result, cookies)
		if err != nil {
			return nil, err
		}
		entries = append(entries, result.Entries...)
		if len(cookie) == 0 {
			return entries, nil
		}
		paging.SetCookie(slices.Clone(cookie))
	}
}

func (qe *QueryExecutor) preparePaging(request *ldap.SearchRequest, baseObject bool) (*ldap.ControlPaging, error) {
	if qe.pageSize <= 0 && !qe.strictPaging {
		return nil, nil
	}
	callerControls := request.Controls
	request.Controls = make([]ldap.Control, 0, len(callerControls)+1)
	for _, control := range callerControls {
		if isNilControl(control) {
			return nil, sdkldap.ErrMalformed
		}
		if control.GetControlType() != ldap.ControlTypePaging {
			request.Controls = append(request.Controls, control)
		}
	}
	if baseObject {
		return nil, nil
	}
	if qe.pageSize <= 0 || int64(qe.pageSize) > math.MaxUint32 {
		return nil, errors.New("LDAP page size is outside the uint32 range")
	}
	paging := ldap.NewControlPaging(uint32(qe.pageSize))
	request.Controls = append(request.Controls, paging)
	return paging, nil
}

func isNilControl(control ldap.Control) bool {
	value := reflect.ValueOf(control)
	return control == nil || value.Kind() == reflect.Pointer && value.IsNil()
}

func (qe *QueryExecutor) fetchPage(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original cancellation sentinel.
	}
	result, err := qe.searcher.Search(request)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, cancelErr //nolint:wrapcheck // Cancellation wins over a simultaneous search error.
	}
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original LDAP error.
	}
	if result == nil {
		return nil, sdkldap.ErrMalformed
	}
	return result, nil
}

func (qe *QueryExecutor) accountPage(result *ldap.SearchResult, baseObject bool, entries int, usedBytes *int) error {
	if len(result.Referrals) != 0 {
		return sdkldap.ErrReferralRejected
	}
	if baseObject && len(result.Entries) > 1 {
		return fmt.Errorf("%w: base-object search returned multiple entries", sdkldap.ErrMalformed)
	}
	for _, entry := range result.Entries {
		if entry == nil {
			return sdkldap.ErrMalformed
		}
		if qe.maxEntries <= 0 {
			continue
		}
		size, err := inventoryEntryBytes(entry)
		if err != nil {
			return err
		}
		if size > qe.maxBytes-*usedBytes {
			return inventoryLimitError("complete inventory exceeds byte budget")
		}
		*usedBytes += size
	}
	if qe.maxEntries > 0 && len(result.Entries) > qe.maxEntries-entries {
		return inventoryLimitError("complete inventory exceeds record budget")
	}
	return nil
}

func inventoryLimitError(message string) error {
	return ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New(message)) //nolint:wrapcheck // Preserve the LDAP result error directly.
}

func inventoryEntryBytes(entry *ldap.Entry) (int, error) {
	size := len(entry.DN) + inventoryEntryOverhead
	for _, attr := range entry.Attributes {
		if attr == nil {
			return 0, fmt.Errorf("%w: complete LDAP search returned nil attribute", sdkldap.ErrMalformed)
		}
		size += len(attr.Name) + inventoryAttributeOverhead
		// Inventory retains both representations returned by go-ldap.
		for _, value := range attr.Values {
			size += len(value) + inventoryValueOverhead
		}
		for _, value := range attr.ByteValues {
			size += len(value) + inventoryValueOverhead
		}
	}
	return size, nil
}

func unpagedEntries(result *ldap.SearchResult, baseObject bool) ([]*ldap.Entry, error) {
	if len(result.Controls) == 0 || !baseObject {
		return result.Entries, nil
	}
	page, ok := result.Controls[0].(*ldap.ControlPaging)
	if !ok || page == nil || len(result.Controls) != 1 {
		return nil, fmt.Errorf("%w: invalid base-object search control", sdkldap.ErrMalformed)
	}
	if len(page.Cookie) != 0 {
		return nil, fmt.Errorf("%w: base-object search returned paging progress", sdkldap.ErrMalformed)
	}
	return result.Entries, nil
}

func (qe *QueryExecutor) nextCookie(result *ldap.SearchResult, cookies map[[sha256.Size]byte]bool) ([]byte, error) {
	if !qe.strictPaging {
		return legacyCookie(result.Controls)
	}
	switch {
	case len(result.Entries) > qe.pageSize:
		return nil, errors.New("complete LDAP search returned an oversized page")
	case len(result.Controls) == 0:
		return nil, errors.New("complete LDAP search omitted paging receipt")
	case len(result.Controls) > 1:
		return nil, errors.New("complete LDAP search returned duplicate or unexpected paging receipts")
	}
	page, ok := result.Controls[0].(*ldap.ControlPaging)
	if !ok || page == nil {
		return nil, malformedPagingReceipt()
	}
	if len(page.Cookie) != 0 {
		if len(page.Cookie) > maxPagingCookieBytes {
			return nil, errors.New("complete LDAP search has an oversized paging cookie")
		}
		hash := sha256.Sum256(page.Cookie)
		if len(result.Entries) == 0 || cookies[hash] {
			return nil, errors.New("complete LDAP search returned invalid or repeated paging progress")
		}
		cookies[hash] = true
	}
	return page.Cookie, nil
}

func legacyCookie(controls []ldap.Control) ([]byte, error) {
	for _, control := range controls {
		if isNilControl(control) {
			return nil, malformedPagingReceipt()
		}
		if control.GetControlType() != ldap.ControlTypePaging {
			continue
		}
		page, ok := control.(*ldap.ControlPaging)
		if !ok || page == nil {
			return nil, malformedPagingReceipt()
		}
		return page.Cookie, nil
	}
	return nil, nil
}

func malformedPagingReceipt() error {
	return fmt.Errorf("%w: complete LDAP search returned malformed paging receipt", sdkldap.ErrMalformed)
}
