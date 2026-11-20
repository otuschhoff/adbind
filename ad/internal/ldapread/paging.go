package ldapread

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"

	"github.com/go-ldap/ldap/v3"
)

var ErrMalformed = errors.New("malformed LDAP search result")

// ErrReferralRejected identifies local refusal, not a server LDAP result code.
var ErrReferralRejected = errors.New("SDK rejected LDAP referral; referrals are not followed")

type PagingOptions struct {
	PageSize, MaxEntries, MaxBytes int
	Strict                         bool
	Unpaged                        bool
	RejectPagingControls           bool
	CountControlBytes              bool
}

func Paging(ctx context.Context, search func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error), searchRequest *ldap.SearchRequest, options PagingOptions) (entries []*ldap.Entry, err error) {
	if searchRequest == nil {
		return nil, ErrMalformed
	}
	if options.Strict && ((!options.Unpaged && options.PageSize <= 0) || options.MaxEntries <= 0 || options.MaxBytes <= 0) {
		return nil, fmt.Errorf("strict complete paging requires positive page, record and byte bounds")
	}
	request := *searchRequest
	baseObject := options.Strict && request.Scope == ldap.ScopeBaseObject
	if baseObject && (request.SizeLimit == 0 || request.SizeLimit > 2) {
		request.SizeLimit = 2
	}
	totalBytes := 0
	cookies := make(map[[32]byte]bool)
	var pagingControl *ldap.ControlPaging
	if options.PageSize > 0 || options.Strict {
		request.Controls = make([]ldap.Control, 0, len(searchRequest.Controls)+1)
		for _, control := range searchRequest.Controls {
			if control == nil || reflect.ValueOf(control).Kind() == reflect.Pointer && reflect.ValueOf(control).IsNil() {
				return nil, ErrMalformed
			}
			if options.RejectPagingControls && control.GetControlType() == ldap.ControlTypePaging {
				return nil, fmt.Errorf("caller paging controls conflict with managed paging policy")
			}
			if control.GetControlType() != ldap.ControlTypePaging {
				request.Controls = append(request.Controls, control)
			}
		}
		if !baseObject && !options.Unpaged {
			entries = make([]*ldap.Entry, 0, options.PageSize)
			pagingControl = ldap.NewControlPaging(uint32(options.PageSize))
			request.Controls = append(request.Controls, pagingControl)
		}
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
			return nil, ErrReferralRejected
		}
		if baseObject && len(sr.Entries) > 1 {
			return nil, fmt.Errorf("%w: base-object search returned multiple entries", ErrMalformed)
		}
		for _, entry := range sr.Entries {
			if entry == nil {
				return nil, ErrMalformed
			}
			if options.MaxEntries > 0 {
				size, err := entryBytes(entry)
				if err != nil {
					return nil, err
				}
				if size > options.MaxBytes-totalBytes {
					return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("complete inventory exceeds byte budget"))
				}
				totalBytes += size
			}
		}
		if options.CountControlBytes {
			for _, control := range sr.Controls {
				page, ok := control.(*ldap.ControlPaging)
				if !ok || page == nil {
					return nil, fmt.Errorf("%w: unsupported response control", ErrMalformed)
				}
				size := len(page.Cookie) + 32
				if size > options.MaxBytes-totalBytes {
					return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("complete inventory exceeds control byte budget"))
				}
				totalBytes += size
			}
		}
		if options.MaxEntries > 0 && len(sr.Entries) > options.MaxEntries-len(entries) {
			return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("complete inventory exceeds record budget"))
		}
		if pagingControl == nil {
			if options.Strict && !baseObject && len(sr.Controls) != 0 {
				return nil, fmt.Errorf("%w: unpaged search returned unexpected control", ErrMalformed)
			}
			if baseObject {
				for _, control := range sr.Controls {
					page, ok := control.(*ldap.ControlPaging)
					if !ok || page == nil || len(sr.Controls) != 1 {
						return nil, fmt.Errorf("%w: invalid base-object search control", ErrMalformed)
					}
					if len(page.Cookie) != 0 {
						return nil, fmt.Errorf("%w: base-object search returned paging progress", ErrMalformed)
					}
				}
			}
			return sr.Entries, nil
		}
		entries = append(entries, sr.Entries...)

		if options.Strict {
			if len(sr.Entries) > options.PageSize {
				return nil, fmt.Errorf("complete LDAP search returned an oversized page")
			}
			if len(sr.Controls) == 0 {
				return nil, fmt.Errorf("complete LDAP search omitted paging receipt")
			}
			if len(sr.Controls) > 1 {
				return nil, fmt.Errorf("complete LDAP search returned duplicate or unexpected paging receipts")
			}
			if sr.Controls[0] == nil || sr.Controls[0].GetControlType() != ldap.ControlTypePaging {
				return nil, fmt.Errorf("%w: complete LDAP search returned malformed paging receipt", ErrMalformed)
			}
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
			return nil, fmt.Errorf("%w: complete LDAP search returned malformed paging receipt", ErrMalformed)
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
