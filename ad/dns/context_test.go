package dns

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestMissingOperationContext(t *testing.T) {
	t.Parallel()

	var ctx context.Context
	client := &Client{}
	if current, err := client.begin(ctx); current != nil || !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("admission returned operation %v, error %v; want invalid options", current, err)
	}
	if message, err := client.query(&operation{ctx: ctx}, dnsmessage.Question{}); message != nil || !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("query returned message %v, error %v; want invalid options", message, err)
	}
}
