package route

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

func TestClassifyErrorPriority(t *testing.T) {
	t.Parallel()
	unavailable := &net.DNSError{IsTemporary: true}
	absent := &net.DNSError{IsNotFound: true}
	for _, test := range []struct {
		name string
		err  error
		want FailureKind
	}{
		{"cancellation outranks protection", errors.Join(ErrProtection, context.Canceled), FailureCanceled},
		{"protection outranks deadline and transport", errors.Join(io.EOF, context.DeadlineExceeded, ErrProtection), FailureProtection},
		{"deadline outranks aggregate order", errors.Join(io.EOF, context.DeadlineExceeded), FailureTimeout},
		{"first retryable cause wins", errors.Join(absent, unavailable, io.EOF), FailureUnavailable},
		{"transport before unavailable wins", errors.Join(io.EOF, unavailable), FailureTransport},
		{"absence survives unclassified cause", errors.Join(absent, errors.New("unknown")), FailureNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ClassifyError(test.err); got != test.want {
				t.Fatalf("ClassifyError(%v) = %q, want %q", test.err, got, test.want)
			}
		})
	}
}
