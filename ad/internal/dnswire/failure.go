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

type FailureTrace struct {
	LookupID, QuestionID uint64
	Record               func(FailureEvidence)
}

type failureTraceKey struct{}

func WithFailureTrace(ctx context.Context, trace FailureTrace) context.Context {
	return context.WithValue(ctx, failureTraceKey{}, trace)
}

func Trace(ctx context.Context) (FailureTrace, bool) {
	trace, ok := ctx.Value(failureTraceKey{}).(FailureTrace)
	return trace, ok
}
