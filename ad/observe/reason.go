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

func (e *reasonedError) Error() string {
	if e == nil || e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *reasonedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func (e *reasonedError) ObserveReason() string {
	if e == nil {
		return ""
	}
	return e.reason
}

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
	if errors.As(err, &reasoned) && reasoned != nil {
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
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return "tls_hostname_mismatch"
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return "tls_unknown_authority"
	}
	if certErr, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		if certErr.Reason == x509.Expired {
			return "tls_certificate_expired"
		}
		return "tls_certificate_invalid"
	}
	if _, ok := errors.AsType[x509.SystemRootsError](err); ok {
		return "tls_system_roots_unavailable"
	}
	if _, ok := errors.AsType[tls.RecordHeaderError](err); ok {
		return "tls_record_header_error"
	}
	if _, ok := errors.AsType[tls.AlertError](err); ok {
		return "tls_alert"
	}
	return ""
}

func classifyTransportError(err error) string {
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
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
