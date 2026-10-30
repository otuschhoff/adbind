package ldapread

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/go-ldap/ldap/v3"
)

var ErrMalformed = errors.New("malformed LDAP search result")

type PagingOptions struct {
	PageSize, MaxEntries, MaxBytes int
	Strict                         bool
}

func Paging(ctx context.Context, search func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error), searchRequest *ldap.SearchRequest, options PagingOptions) (entries []*ldap.Entry, err error) {
	if searchRequest == nil {
		return nil, ErrMalformed
	}
	if options.Strict && (options.PageSize <= 0 || options.MaxEntries <= 0 || options.MaxBytes <= 0) {
		return nil, fmt.Errorf("strict complete paging requires positive page, record and byte bounds")
	}
	request := *searchRequest
	totalBytes := 0
	cookies := make(map[[32]byte]bool)
	var pagingControl *ldap.ControlPaging
	if options.PageSize > 0 {
		entries = make([]*ldap.Entry, 0, options.PageSize)
		pagingControl = ldap.NewControlPaging(uint32(options.PageSize))
		request.Controls = make([]ldap.Control, 0, len(searchRequest.Controls)+1)
		for _, control := range searchRequest.Controls {
			if control == nil {
				return nil, ErrMalformed
			}
			if control.GetControlType() != ldap.ControlTypePaging {
				request.Controls = append(request.Controls, control)
			}
		}
		request.Controls = append(request.Controls, pagingControl)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sr, err := search(ctx, &request)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		if sr == nil {
			return nil, ErrMalformed
		}
		if len(sr.Referrals) != 0 {
			return nil, fmt.Errorf("complete LDAP search returned unresolved referrals")
		}
		for _, entry := range sr.Entries {
			if entry == nil {
				return nil, ErrMalformed
			}
			if options.MaxEntries > 0 {
				size := len(entry.DN) + 128
				for _, attr := range entry.Attributes {
					if attr == nil {
						return nil, fmt.Errorf("complete LDAP search returned nil attribute")
					}
					size += len(attr.Name) + 96
					for _, value := range attr.Values {
						size += len(value) + 32
					}
					for _, value := range attr.ByteValues {
						size += len(value) + 32
					}
				}
				if size > options.MaxBytes-totalBytes {
					return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("complete inventory exceeds byte budget"))
				}
				totalBytes += size
			}
		}
		if options.MaxEntries > 0 && len(sr.Entries) > options.MaxEntries-len(entries) {
			return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("complete inventory exceeds record budget"))
		}
		if pagingControl == nil {
			return sr.Entries, nil
		}
		entries = append(entries, sr.Entries...)

		if options.Strict && (len(sr.Controls) != 1 || sr.Controls[0] == nil ||
			sr.Controls[0].GetControlType() != ldap.ControlTypePaging || len(sr.Entries) > options.PageSize) {
			return nil, fmt.Errorf("complete LDAP search has invalid paging receipt or page size")
		}
		control := ldap.FindControl(sr.Controls, ldap.ControlTypePaging)
		if control == nil {
			if options.Strict {
				return nil, fmt.Errorf("complete LDAP search omitted paging receipt")
			}
			return entries, nil
		}
		pagingResult, ok := control.(*ldap.ControlPaging)
		if !ok || pagingResult == nil {
			return nil, ErrMalformed
		}
		if options.Strict && len(pagingResult.Cookie) > 4096 {
			return nil, fmt.Errorf("complete LDAP search has an oversized paging cookie")
		}
		if len(pagingResult.Cookie) == 0 {
			return entries, nil
		}
		if options.Strict {
			hash := sha256.Sum256(pagingResult.Cookie)
			if len(sr.Entries) == 0 || cookies[hash] {
				return nil, fmt.Errorf("complete LDAP search returned invalid or repeated paging progress")
			}
			cookies[hash] = true
		}
		pagingControl.SetCookie(append([]byte(nil), pagingResult.Cookie...))
	}
}
