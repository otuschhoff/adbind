package ldaputil

import (
	"context"
	"errors"
	"fmt"

	sdkldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

// SearchBounded collects a complete response from a borrowed connection within
// the daemon's proxy search bounds.
func SearchBounded(ctx context.Context, conn AsyncSearcher, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if request == nil {
		return nil, missingSearchRequest()
	}
	response := conn.SearchAsync(ctx, request, 0)
	if response == nil {
		return nil, sdkldap.ErrMalformed
	}
	defer cancelAndDrain(cancel, response)
	search := boundedSearch{maxBytes: maxBytes, sizeLimit: request.SizeLimit}
	for response.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err //nolint:wrapcheck // Preserve the original cancellation sentinel.
		}
		if err := search.consume(response); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original cancellation sentinel.
	}
	if err := response.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original producer error.
	}
	if err := searchConnectionError(conn); err != nil {
		return nil, err
	}
	return &search.result, nil
}

type boundedSearch struct {
	result              ldap.SearchResult
	maxBytes, sizeLimit int
	bytes, values       int
}

func (s *boundedSearch) consume(response ldap.Response) error {
	if entry := response.Entry(); entry != nil {
		if err := s.addEntry(entry); err != nil {
			return err
		}
	}
	if response.Referral() != "" {
		return ldapResultError(ldap.LDAPResultUnwillingToPerform, sdkldap.ErrReferralRejected)
	}
	for _, control := range response.Controls() {
		if err := s.addControl(control); err != nil {
			return err
		}
	}
	return nil
}

func (s *boundedSearch) addEntry(entry *ldap.Entry) error {
	s.bytes += len(entry.DN) + 32
	for _, attr := range entry.Attributes {
		if attr == nil {
			return sdkldap.ErrMalformed
		}
		s.bytes += len(attr.Name) + 16
		if len(attr.ByteValues) != 0 {
			s.values += len(attr.ByteValues)
			for _, value := range attr.ByteValues {
				s.bytes += len(value) + 8
			}
			continue
		}
		s.values += len(attr.Values)
		for _, value := range attr.Values {
			s.bytes += len(value) + 8
		}
	}
	overBudget := s.bytes > s.maxBytes || s.values > 8192 || len(entry.Attributes) > 128
	atSizeLimit := s.sizeLimit > 0 && len(s.result.Entries) >= s.sizeLimit
	if overBudget || atSizeLimit {
		return ldapResultError(ldap.LDAPResultAdminLimitExceeded, errors.New("bounded LDAP result budget exceeded"))
	}
	s.result.Entries = append(s.result.Entries, entry)
	return nil
}

func (s *boundedSearch) addControl(control ldap.Control) error {
	const maxPagingCookieBytes = 4096
	page, ok := control.(*ldap.ControlPaging)
	switch {
	case !ok || page == nil:
		return ldapResultError(ldap.LDAPResultUnavailableCriticalExtension,
			fmt.Errorf("%w: malformed or unsupported upstream paging receipt", sdkldap.ErrMalformed))
	case len(s.result.Controls) != 0:
		return ldapResultError(ldap.LDAPResultUnavailableCriticalExtension, errors.New("duplicate upstream paging receipt"))
	case len(page.Cookie) > maxPagingCookieBytes:
		return ldapResultError(ldap.LDAPResultUnavailableCriticalExtension, errors.New("oversized upstream paging cookie"))
	}
	s.bytes += len(page.Cookie) + 32
	if s.bytes > s.maxBytes {
		return ldapResultError(ldap.LDAPResultAdminLimitExceeded, errors.New("bounded LDAP control budget exceeded"))
	}

	s.result.Controls = append(s.result.Controls, control)
	return nil
}

func ldapResultError(code uint16, cause error) error {
	return ldap.NewError(code, cause) //nolint:wrapcheck // Preserve the LDAP result error directly.
}
