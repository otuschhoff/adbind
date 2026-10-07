package dcrouter

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

type FailureKind string

const (
	FailureNone          FailureKind = "none"
	FailureCanceled      FailureKind = "canceled"
	FailureTransport     FailureKind = "transport"
	FailureTimeout       FailureKind = "timeout"
	FailureUnavailable   FailureKind = "unavailable"
	FailureAuthorization FailureKind = "authorization"
	FailureCredentials   FailureKind = "invalid-credentials"
	FailureNotFound      FailureKind = "not-found"
	FailureOther         FailureKind = "other"
	FailureProtection    FailureKind = "protection"
)

func ClassifyError(err error) FailureKind {
	if err == nil {
		return FailureNone
	}
	if errors.Is(err, context.Canceled) {
		return FailureCanceled
	}
	if errors.Is(err, ldaptransport.ErrProtection) || errors.Is(err, ldaptransport.ErrProxyProtocol) {
		return FailureProtection
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return FailureTimeout
	}
	var aggregate interface{ Unwrap() []error }
	if errors.As(err, &aggregate) {
		kind := FailureOther
		for _, cause := range aggregate.Unwrap() {
			classified := ClassifyError(cause)
			if classified == FailureTransport || classified == FailureTimeout || classified == FailureUnavailable {
				return classified
			}
			if classified != FailureOther {
				kind = classified
			}
		}
		return kind
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return FailureTimeout
	}
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		switch ldapErr.ResultCode {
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
		}
	}
	var dnsErr *net.DNSError
	var krbErr messages.KRBError
	if errors.As(err, &krbErr) {
		return classifyKRBCode(krbErr.ErrorCode)
	}
	var krbPointer *messages.KRBError
	if errors.As(err, &krbPointer) {
		return classifyKRBCode(krbPointer.ErrorCode)
	}
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return FailureTimeout
		}
		if dnsErr.IsNotFound {
			return FailureNotFound
		}
		if dnsErr.IsTemporary {
			return FailureUnavailable
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EPIPE) {
		return FailureTransport
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return FailureTransport
	}
	return FailureOther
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

func Retryable(err error) bool {
	switch ClassifyError(err) {
	case FailureTransport, FailureTimeout, FailureUnavailable:
		return true
	default:
		return false
	}
}
