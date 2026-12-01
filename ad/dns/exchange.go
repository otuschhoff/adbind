package dns

import (
	"context"
	"errors"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

// Exchange sends one question to the supplied DNS server (default port 53).
// It validates the reply, retries truncated UDP over TCP, and follows a bounded
// CNAME chain on that same server. It returns negative wire replies, including
// their authority records, without converting them into lookup errors.
// The caller owns endpoint selection, deadlines, health feedback and caching.
// A nil dial uses the standard network dialer.
func Exchange(ctx context.Context, server string, question dnsmessage.Question, dial func(context.Context, string, string) (net.Conn, error)) (*dnsmessage.Message, error) {
	if ctx == nil || server == "" {
		return nil, errors.New("dns exchange requires a context and server")
	}
	endpoint := dnswire.Endpoint(server, dnswire.DefaultPort)
	return dnswire.WalkAliases(question, func(q dnsmessage.Question) (*dnsmessage.Message, error) { //nolint:wrapcheck // Preserve the wire error for endpoint feedback.
		return dnswire.Exchange(ctx, endpoint, q, dial, dnswire.Limits{})
	})
}

// AnswerTTL returns the lifetime supported by a DNS answer. Negative answers
// require usable SOA evidence and are capped by negativeLimit; a nonpositive
// limit disables negative retention. This does not store or mutate the answer.
func AnswerTTL(reply *dnsmessage.Message, negativeLimit time.Duration) time.Duration {
	if reply == nil {
		return 0
	}
	return dnswire.AnswerTTL(reply, negativeLimit)
}
