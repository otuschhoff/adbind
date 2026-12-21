package kdcforward

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	maxProxyMessageOverhead = 4096
	maxProxyMessageBytes    = MaxFrame + maxProxyMessageOverhead
	kerberosContentType     = "application/kerberos"
)

// ProxyRoundTrip reads and closes one bounded Kerberos proxy request.
func ProxyRoundTrip(ctx context.Context, request *http.Request, provider func(context.Context, string) ([]string, error), options Options) (*http.Response, error) {
	if request == nil || request.Body == nil {
		return nil, errors.New("KDC proxy round trip requires HTTP request body")
	}
	defer func() { _ = request.Body.Close() }() // The request reader is owned here.
	if ctx == nil {
		return nil, errors.New("KDC proxy round trip requires context")
	}
	if provider == nil {
		return nil, errors.New("KDC proxy round trip requires candidate provider")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start KDC proxy round trip: %w", err)
	}
	encoded, err := io.ReadAll(io.LimitReader(request.Body, maxProxyMessageBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read KDC proxy request body: %w", err)
	}
	if len(encoded) > maxProxyMessageBytes {
		return nil, errors.New("oversized KDC proxy message")
	}
	var message types.KDCProxyMessage
	if decodeErr := message.Unmarshal(encoded); decodeErr != nil {
		return nil, fmt.Errorf("decode KDC proxy message: %w", decodeErr)
	}
	payload, err := message.KerberosMessage()
	if err != nil {
		return nil, fmt.Errorf("extract KDC proxy payload: %w", err)
	}
	realm, _, err := ExtractRealm(payload)
	if err != nil {
		return nil, err
	}
	candidates, err := provider(ctx, realm)
	if err != nil {
		return nil, err
	}
	response, err := Race(ctx, payload, candidates, realm, "auto", options)
	if err != nil {
		return nil, err
	}
	reply, err := types.NewKDCProxyMessage(response, realm, 0)
	if err != nil {
		return nil, fmt.Errorf("build KDC proxy reply: %w", err)
	}
	body, err := reply.Marshal()
	if err != nil {
		return nil, fmt.Errorf("encode KDC proxy reply: %w", err)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{kerberosContentType}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    request,
	}, nil
}
