// Package identityquery owns transport-neutral public identity queries.
package identityquery

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

// Code classifies a query outcome independently of its backend error.
type Code string

// Query outcomes distinguish success, lookup failures, and enumeration exhaustion.
const (
	Found          Code = "found"
	NotFound       Code = "not_found"
	Unsupported    Code = "unsupported"
	InvalidRequest Code = "invalid_request"
	InvalidMapping Code = "invalid_mapping"
	Ambiguous      Code = "ambiguous"
	Unavailable    Code = "unavailable"
	Busy           Code = "busy"
	TooLarge       Code = "too_large"
	Cancelled      Code = "cancelled"
	Deadline       Code = "deadline"
	Denied         Code = "denied"
	EnumerationEnd Code = "enumeration_end"
)

// Error carries an outcome code and retains the underlying cause for unwrapping.
type Error struct {
	Code  Code
	Cause error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("identity query %s: %v", e.Code, e.Cause)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// CodeOf returns Found for nil and Unavailable for unrecognized errors.
// Context cancellation, deadlines, and identity changes take precedence over
// wrapped Error codes, which otherwise take precedence over backend error codes.
func CodeOf(err error) Code {
	if err == nil {
		return Found
	}
	switch {
	case errors.Is(err, context.Canceled):
		return Cancelled
	case errors.Is(err, context.DeadlineExceeded):
		return Deadline
	case errors.Is(err, ldapattr.ErrIdentityChanged):
		return Busy
	}
	if failure, ok := errors.AsType[*Error](err); ok {
		return failure.Code
	}
	switch {
	case errors.Is(err, ldapattr.ErrIdentityNotFound), ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return NotFound
	case errors.Is(err, ldapattr.ErrAmbiguousMapping):
		return Ambiguous
	case errors.Is(err, ldapattr.ErrInvalidMapping), errors.Is(err, ldapattr.ErrMissingMapping):
		return InvalidMapping
	case ldap.IsErrorWithCode(err, ldap.LDAPResultBusy):
		return Busy
	case errors.Is(err, fs.ErrPermission), ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights):
		return Denied
	case ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded), ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded):
		return TooLarge
	default:
		return Unavailable
	}
}

func failure(code Code, cause error) error { return &Error{Code: code, Cause: cause} }

func classified(err error) error {
	if err == nil {
		return nil
	}
	return failure(CodeOf(err), err)
}
