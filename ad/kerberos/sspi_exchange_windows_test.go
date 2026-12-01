package kerberos_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

func TestOpenSSPIExchangeCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	exchange, err := kerberos.OpenSSPIExchange(ctx)
	if exchange != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("exchange = %v, error = %v; want no handle and cancellation", exchange, err)
	}
}

func TestSSPIExchangeZeroValue(t *testing.T) {
	t.Parallel()
	var exchange kerberos.SSPIExchange
	if !exchange.Closed() || exchange.Close() != nil {
		t.Fatal("zero exchange must own no handles")
	}
	if _, err := exchange.Protection(t.Context()); err == nil {
		t.Fatal("empty exchange reported negotiated protection")
	}
	if _, _, err := exchange.Unwrap(nil, 0); err == nil {
		t.Fatal("empty exchange accepted a record")
	}
}
