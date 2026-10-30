package route

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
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

var ErrProtection = errors.New("endpoint protection failure")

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
		kind := FailureOther
		for _, cause := range aggregate.Unwrap() {
			value := ClassifyError(cause)
			if value == FailureTransport || value == FailureTimeout || value == FailureUnavailable {
				return value
			}
			if value != FailureOther {
				kind = value
			}
		}
		return kind
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return FailureTimeout
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsNotFound {
			return FailureNotFound
		}
		if dns.IsTemporary {
			return FailureUnavailable
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EPIPE) {
		return FailureTransport
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return FailureTransport
	}
	return FailureOther
}
