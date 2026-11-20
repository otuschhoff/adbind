// Package kdc is a pre-release migration bridge for the daemon's KDC transport.
// SDK consumers should not import this compatibility package.
package kdc

import (
	"context"
	"io"
	"net/http"

	"github.com/otuschhoff/adbind/ad/internal/kdc"
)

const (
	DialTimeout    = kdc.DialTimeout
	RequestTimeout = kdc.RequestTimeout
	MaxFrame       = kdc.MaxFrame
)

type Options = kdc.Options

func ExtractRealm(payload []byte) (string, string, error) { return kdc.ExtractRealm(payload) }
func ReadFrame(reader io.Reader) ([]byte, error)          { return kdc.ReadFrame(reader) }
func WriteFrame(writer io.Writer, payload []byte) error   { return kdc.WriteFrame(writer, payload) }
func Forward(ctx context.Context, payload []byte, candidate, transport string, options Options) ([]byte, error) {
	return kdc.Forward(ctx, payload, candidate, transport, options)
}

func Race(ctx context.Context, payload []byte, candidates []string, realm, reqType, transport string, options Options) ([]byte, string, string, error) {
	return kdc.Race(ctx, payload, candidates, realm, reqType, transport, options)
}

func ProxyRoundTrip(ctx context.Context, request *http.Request, provider func(context.Context, string) ([]string, error), options Options) (*http.Response, error) {
	return kdc.ProxyRoundTrip(ctx, request, provider, options)
}
