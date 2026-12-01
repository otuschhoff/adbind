package kdcforward

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/otuschhoff/gokrb5/v8/types"
)

// ProxyRoundTrip reads and closes one bounded Kerberos proxy request.
func ProxyRoundTrip(ctx context.Context, request *http.Request, provider func(context.Context, string) ([]string, error), options Options) (*http.Response, error) {
	defer func() { _ = request.Body.Close() }() // The request reader is owned here.
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve context identity.
	}
	encoded, err := io.ReadAll(io.LimitReader(request.Body, MaxFrame+4097))
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve body reader errors.
	}
	if len(encoded) > MaxFrame+4096 {
		return nil, errors.New("oversized KDC proxy message")
	}
	var message types.KDCProxyMessage
	if decodeErr := message.Unmarshal(encoded); decodeErr != nil {
		return nil, decodeErr //nolint:wrapcheck // Preserve proxy codec errors.
	}
	payload, err := message.KerberosMessage()
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve proxy codec errors.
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
		return nil, err //nolint:wrapcheck // Preserve proxy codec errors.
	}
	body, err := reply.Marshal()
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve proxy codec errors.
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/kerberos"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    request,
	}, nil
}
