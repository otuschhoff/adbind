package ldapproxy

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func credentialOutage(err error) bool {
	if err == nil || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.Canceled) || errors.Is(err, domain.ErrProxyEligibility) || errors.Is(err, ldaptransport.ErrProtection) || errors.Is(err, ldaptransport.ErrProxyProtocol) {
		return false
	}
	if aggregate, ok := err.(interface{ Unwrap() []error }); ok {
		causes := aggregate.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !credentialOutage(cause) {
				return false
			}
		}
		return true
	}
	// Inspect only this layer so a single wrapper cannot skip an aggregate.
	if failure, ok := err.(*ldap.Error); ok {
		return ldapCredentialOutage(failure)
	}
	if cause := errors.Unwrap(err); cause != nil {
		return credentialOutage(cause)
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
			return credentialOutage(cause)
		}
		return true
	case ldap.ErrorNetwork:
		return credentialOutage(failure.Err)
	default:
		return false
	}
}
