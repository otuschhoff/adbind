package krb5

import (
	"context"
	"errors"
	"net/http"
	"sync"
)

func (transport *recordedTransport) SetContext(ctx context.Context) {
	transport.mu.Lock()
	transport.cause = nil
	transport.mu.Unlock()
	transport.clientKDCTransport.SetContext(ctx)
}

// The vendor's networking errors format rather than unwrap their causes.
// Retain the authoritative transport cause behind that compatibility surface.
type recordedTransport struct {
	clientKDCTransport
	mu    sync.Mutex
	cause error
}

func (transport *recordedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.clientKDCTransport.RoundTrip(request)
	transport.mu.Lock()
	transport.cause = err
	transport.mu.Unlock()
	return response, err //nolint:wrapcheck // Forward the same transport error recorded for later classification.
}

func (transport *recordedTransport) Cause() error {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return transport.cause
}

func transportError(err error, transport clientTransport) error {
	if source, ok := transport.(interface{ Cause() error }); ok && err != nil {
		return errors.Join(err, source.Cause())
	}
	return err
}
