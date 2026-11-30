package ldapproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func credentialOutage(err error) bool {
	// go-ldap's Unwrap dereferences its receiver, including during errors.Is.
	if err == nil || hasNilLDAPError(err) {
		return false
	}
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, context.Canceled), errors.Is(err, domain.ErrProxyEligibility),
		errors.Is(err, ldaptransport.ErrProtection), errors.Is(err, ldaptransport.ErrProxyProtocol):
		return false
	}
	return credentialOutageCause(err)
}

func hasNilLDAPError(err error) bool {
	if failure, ok := ldapErrorNode(err); ok && failure == nil {
		return true
	}
	if aggregate, ok := err.(interface{ Unwrap() []error }); ok {
		for _, cause := range aggregate.Unwrap() {
			if hasNilLDAPError(cause) {
				return true
			}
		}
		return false
	}
	cause := errors.Unwrap(err)
	return cause != nil && hasNilLDAPError(cause)
}

func ldapErrorNode(err error) (*ldap.Error, bool) {
	// A tree-wide type lookup could cross a join and skip other causes.
	return reflect.TypeAssert[*ldap.Error](reflect.ValueOf(err))
}

func credentialOutageCause(err error) bool {
	if err == nil {
		return false
	}
	if aggregate, ok := err.(interface{ Unwrap() []error }); ok {
		causes := aggregate.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !credentialOutageCause(cause) {
				return false
			}
		}
		return true
	}
	if failure, ok := ldapErrorNode(err); ok {
		return ldapCredentialOutage(failure)
	}
	if cause := errors.Unwrap(err); cause != nil {
		return credentialOutageCause(cause)
	}
	kind := dcrouter.ClassifyError(err)
	return kind == dcrouter.FailureTransport || kind == dcrouter.FailureTimeout || errors.Is(err, io.EOF)
}

func ldapCredentialOutage(failure *ldap.Error) bool {
	switch failure.ResultCode {
	case ldap.LDAPResultBusy, ldap.LDAPResultUnavailable, ldap.LDAPResultTimeLimitExceeded:
		cause := failure.Err
		if cause == nil {
			return true
		}
		// A typed inner cause must not be hidden by an unavailable wrapper.
		var inner *ldap.Error
		var network net.Error
		_, aggregate := cause.(interface{ Unwrap() []error })
		if errors.Unwrap(cause) != nil || errors.As(cause, &inner) || errors.As(cause, &network) ||
			errors.Is(cause, context.DeadlineExceeded) || aggregate {
			return credentialOutageCause(cause)
		}
		return true
	case ldap.ErrorNetwork:
		return credentialOutageCause(failure.Err)
	default:
		return false
	}
}
