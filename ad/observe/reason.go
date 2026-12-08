package observe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
)

// Reasoner may be implemented by errors to expose a redacted, low-cardinality
// failure reason for SDK diagnostics without leaking request or secret data.
type Reasoner interface {
	ObserveReason() string
}

type reasonedError struct {
	err    error
	reason string
}

func (e *reasonedError) Error() string         { return e.err.Error() }
func (e *reasonedError) Unwrap() error         { return e.err }
func (e *reasonedError) ObserveReason() string { return e.reason }

// WithReason attaches a redacted, low-cardinality failure reason to err while
// preserving errors.Is and errors.As matching against the underlying error.
// Callers must pass only constant or bounded category strings, never raw
// error messages, user identifiers, queries, or secret material.
func WithReason(err error, reason string) error {
	if err == nil || reason == "" {
		return err
	}
	return &reasonedError{err: err, reason: reason}
}

// Reason returns a redacted, low-cardinality failure category for err, or ""
// when err is nil, canceled, or has no recognized safe classification.
// It never returns raw err.Error() strings.
func Reason(err error) string {
	if err == nil || errors.Is(err, context.Canceled) {
		return ""
	}
	var reasoned Reasoner
	if errors.As(err, &reasoned) {
		if reason := reasoned.ObserveReason(); reason != "" {
			return reason
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ""
	}
	if reason := classifyTLSError(err); reason != "" {
		return reason
	}
	return classifyTransportError(err)
}

func classifyTLSError(err error) string {
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return "tls_hostname_mismatch"
	}
	var authErr x509.UnknownAuthorityError
	if errors.As(err, &authErr) {
		return "tls_unknown_authority"
	}
	var certErr x509.CertificateInvalidError
	if errors.As(err, &certErr) {
		if certErr.Reason == x509.Expired {
			return "tls_certificate_expired"
		}
		return "tls_certificate_invalid"
	}
	var rootsErr x509.SystemRootsError
	if errors.As(err, &rootsErr) {
		return "tls_system_roots_unavailable"
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return "tls_record_header_error"
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return "tls_alert"
	}
	return ""
}

func classifyTransportError(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "network_unreachable"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	default:
		return ""
	}
}
