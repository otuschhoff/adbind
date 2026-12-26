package dcrouter

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/ldap/v3"
)

const maxClassifyDepth = 16

// ClassifyError categorizes an operation error for routing and health decisions.
func ClassifyError(err error) FailureKind {
	kind := FailureOther
	func() {
		// Guard against third-party error implementations (such as typed-nil
		// *ldap.Error) whose Unwrap/Is/Timeout methods panic on a nil receiver.
		defer func() {
			if recover() != nil {
				kind = FailureOther
			}
		}()
		kind = classifyError(err, 0)
	}()
	return kind
}

func classifyError(err error, depth int) FailureKind {
	switch {
	case err == nil:
		return FailureNone
	case depth > maxClassifyDepth:
		return FailureOther
	case errors.Is(err, context.Canceled):
		return FailureCanceled
	case errors.Is(err, ldaptransport.ErrProtection) || errors.Is(err, ldaptransport.ErrProxyProtocol):
		return FailureProtection
	case errors.Is(err, context.DeadlineExceeded):
		return FailureTimeout
	}
	var aggregate interface{ Unwrap() []error }
	if errors.As(err, &aggregate) && aggregate != nil {
		return classifyJoinedErrors(aggregate.Unwrap(), depth+1)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr != nil && netErr.Timeout() {
		return FailureTimeout
	}
	if ldapErr, ok := errors.AsType[*ldap.Error](err); ok && ldapErr != nil {
		if kind := classifyLDAPCode(ldapErr.ResultCode); kind != FailureOther {
			return kind
		}
	}
	return classifyProtocolOrTransportError(err)
}

func classifyProtocolOrTransportError(err error) FailureKind {
	if krbErr, ok := errors.AsType[messages.KRBError](err); ok {
		return classifyKRBCode(krbErr.ErrorCode)
	}
	if krbPointer, ok := errors.AsType[*messages.KRBError](err); ok && krbPointer != nil {
		return classifyKRBCode(krbPointer.ErrorCode)
	}
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr != nil {
		switch {
		case dnsErr.IsTimeout:
			return FailureTimeout
		case dnsErr.IsNotFound:
			return FailureNotFound
		case dnsErr.IsTemporary:
			return FailureUnavailable
		}
	}
	if isTransportError(err) {
		return FailureTransport
	}
	return FailureOther
}

func isTransportError(err error) bool {
	for _, cause := range [...]error{io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, cause) {
			return true
		}
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr != nil
}

func classifyJoinedErrors(causes []error, depth int) FailureKind {
	kind := FailureOther
	for _, cause := range causes {
		classified := classifyError(cause, depth)
		if isRetryableFailure(classified) {
			return classified
		}
		if classified != FailureOther {
			kind = classified
		}
	}
	return kind
}

func classifyLDAPCode(code uint16) FailureKind {
	switch code {
	case ldap.LDAPResultInvalidCredentials:
		return FailureCredentials
	case ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultStrongAuthRequired, ldap.LDAPResultConfidentialityRequired:
		return FailureAuthorization
	case ldap.LDAPResultNoSuchObject:
		return FailureNotFound
	case ldap.LDAPResultBusy, ldap.LDAPResultUnavailable:
		return FailureUnavailable
	case ldap.LDAPResultTimeLimitExceeded:
		return FailureTimeout
	case ldap.ErrorNetwork:
		return FailureTransport
	default:
		return FailureOther
	}
}

func classifyKRBCode(code int32) FailureKind {
	switch code {
	case errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN:
		return FailureNotFound
	case errorcode.KDC_ERR_PREAUTH_FAILED, errorcode.KRB_AP_ERR_BAD_INTEGRITY:
		return FailureCredentials
	case errorcode.KDC_ERR_POLICY, errorcode.KDC_ERR_CLIENT_REVOKED:
		return FailureAuthorization
	case errorcode.KDC_ERR_SVC_UNAVAILABLE:
		return FailureUnavailable
	default:
		return FailureOther
	}
}

// Retryable reports whether an error category can be retried on another endpoint.
func Retryable(err error) bool {
	return isRetryableFailure(ClassifyError(err))
}

func isRetryableFailure(kind FailureKind) bool {
	return kind == FailureTransport || kind == FailureTimeout || kind == FailureUnavailable
}
