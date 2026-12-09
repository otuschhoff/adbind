package dcroute

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
)

// FailureKind classifies an attempt for routing and health accounting.
type FailureKind string

// Failure kinds distinguish endpoint failures from operation-local failures.
const (
	FailureNone          FailureKind = "none"
	FailureCanceled      FailureKind = "canceled"
	FailureTransport     FailureKind = "transport"
	FailureTimeout       FailureKind = "timeout"
	FailureUnavailable   FailureKind = "unavailable"
	FailureAuthorization FailureKind = "authorization"
	FailureCredentials   FailureKind = "invalid-credentials" //nolint:gosec // This is a public failure label, not a credential.
	FailureNotFound      FailureKind = "not-found"
	FailureOther         FailureKind = "other"
	FailureProtection    FailureKind = "protection"
)

// ErrProtection indicates that endpoint protection requirements were not met.
var ErrProtection = errors.New("endpoint protection failure")

// ClassifyError distinguishes retryable endpoint errors from other failures.
func ClassifyError(err error) FailureKind {
	if err == nil {
		return FailureNone
	}
	if errors.Is(err, context.Canceled) {
		return FailureCanceled
	}
	if errors.Is(err, ErrProtection) {
		return FailureProtection
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return FailureTimeout
	}
	if aggregate, ok := err.(interface{ Unwrap() []error }); ok {
		return classifyCauses(aggregate.Unwrap())
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return FailureTimeout
	}
	if dns, ok := errors.AsType[*net.DNSError](err); ok {
		if dns.IsNotFound {
			return FailureNotFound
		}
		if dns.IsTemporary {
			return FailureUnavailable
		}
	}
	if isTransportError(err) {
		return FailureTransport
	}
	return FailureOther
}

func isTransportError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	var op *net.OpError
	return errors.As(err, &op)
}

func classifyCauses(causes []error) FailureKind {
	kind := FailureOther
	for _, cause := range causes {
		value := ClassifyError(cause)
		if retryableFailure(value) {
			return value
		}
		if value != FailureOther {
			kind = value
		}
	}
	return kind
}

func retryableFailure(kind FailureKind) bool {
	return kind == FailureTransport || kind == FailureTimeout || kind == FailureUnavailable
}
