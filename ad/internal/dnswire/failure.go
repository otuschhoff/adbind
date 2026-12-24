package dnswire

import (
	"context"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
)

// FailureEvidence is payload-free, private evidence for an actual failed
// question, not provisional negatives, successful questions or skipped work.
type FailureEvidence struct {
	QuestionID               uint64
	Server                   netip.AddrPort
	Address, Transport, Kind string
	RCode                    dnsmessage.RCode
	HasResponse              bool
}

// FailureTrace attributes failed questions to the owning lookup.
type FailureTrace struct {
	LookupID, QuestionID uint64
	Record               func(FailureEvidence)
}

type failureTraceKey struct{}

// WithFailureTrace attaches private failure attribution to a lookup.
func WithFailureTrace(ctx context.Context, trace FailureTrace) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, failureTraceKey{}, trace)
}

// Trace reports the failure attribution attached to the request.
func Trace(ctx context.Context) (FailureTrace, bool) {
	if ctx == nil {
		return FailureTrace{}, false
	}
	trace, ok := ctx.Value(failureTraceKey{}).(FailureTrace)
	return trace, ok
}
