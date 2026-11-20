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
	if failure, ok := err.(*ldap.Error); ok {
		switch failure.ResultCode {
		case ldap.LDAPResultBusy, ldap.LDAPResultUnavailable, ldap.LDAPResultTimeLimitExceeded:
			// A typed inner cause must not be hidden by an unavailable wrapper.
			if cause := failure.Err; cause != nil {
				if errors.Unwrap(cause) != nil {
					return credentialOutage(cause)
				}
				var inner *ldap.Error
				var network net.Error
				if errors.As(cause, &inner) || errors.As(cause, &network) || errors.Is(cause, context.DeadlineExceeded) {
					return credentialOutage(cause)
				}
				if _, ok := cause.(interface{ Unwrap() []error }); ok {
					return credentialOutage(cause)
				}
			}
			return true
		case ldap.ErrorNetwork:
			return credentialOutage(failure.Err)
		default:
			return false
		}
	}
	if cause := errors.Unwrap(err); cause != nil {
		return credentialOutage(cause)
	}
	switch dcrouter.ClassifyError(err) {
	case dcrouter.FailureTransport, dcrouter.FailureTimeout:
		return true
	}
	return errors.Is(err, io.EOF)
}
