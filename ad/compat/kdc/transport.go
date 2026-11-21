// Package kdc is a pre-release migration bridge for the daemon's KDC transport.
// SDK consumers should not import this compatibility package.
package kdc

import (
	"context"
	"io"
	"net/http"

	"github.com/otuschhoff/adbind/ad/internal/kdc"
)

// Shared KDC transport timeouts and frame limit.
const (
	DialTimeout    = kdc.DialTimeout
	RequestTimeout = kdc.RequestTimeout
	MaxFrame       = kdc.MaxFrame
)

// Options configures the shared KDC transport.
type Options = kdc.Options

// ExtractRealm identifies the realm and message type of a Kerberos request.
func ExtractRealm(payload []byte) (string, string, error) {
	return kdc.ExtractRealm(payload) //nolint:wrapcheck // Preserve the original decode error.
}

// ReadFrame reads one length-prefixed Kerberos message.
func ReadFrame(reader io.Reader) ([]byte, error) {
	return kdc.ReadFrame(reader) //nolint:wrapcheck // Preserve framing errors and EOF identity.
}

// WriteFrame writes one length-prefixed Kerberos message.
func WriteFrame(writer io.Writer, payload []byte) error {
	return kdc.WriteFrame(writer, payload) //nolint:wrapcheck // Preserve the original framing or write error.
}

// Forward sends a Kerberos request to one candidate.
func Forward(ctx context.Context, payload []byte, candidate, transport string, options Options) ([]byte, error) {
	return kdc.Forward(ctx, payload, candidate, transport, options) //nolint:wrapcheck // Preserve transport error identity.
}

// Race forwards a request through the shared KDC candidate race.
func Race(ctx context.Context, payload []byte, candidates []string, realm, reqType, transport string, options Options) ([]byte, string, string, error) {
	return kdc.Race(ctx, payload, candidates, realm, reqType, transport, options) //nolint:wrapcheck // Preserve the aggregated attempt error.
}

// ProxyRoundTrip handles one KDC proxy request using the supplied candidate provider.
func ProxyRoundTrip(ctx context.Context, request *http.Request, provider func(context.Context, string) ([]string, error), options Options) (*http.Response, error) {
	return kdc.ProxyRoundTrip(ctx, request, provider, options) //nolint:wrapcheck // Preserve the original proxy error.
}
