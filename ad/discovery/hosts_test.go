package discovery_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/otuschhoff/adbind/ad/discovery"
)

func TestResolveHosts(t *testing.T) {
	t.Parallel()
	failure := errors.New("fixture lookup failed")
	got := discovery.ResolveHosts(t.Context(), []string{"DC.EXAMPLE.TEST", "dc.example.test", "missing"}, func(_ context.Context, host string) ([]string, error) {
		if host == "dc.example.test" {
			return []string{"192.0.2.1"}, nil
		}
		return nil, failure
	})
	if len(got) != 2 || !slices.Equal(got["dc.example.test"].Addresses, []string{"192.0.2.1"}) ||
		got["dc.example.test"].Err != nil || !errors.Is(got["missing"].Err, failure) {
		t.Fatalf("unexpected host results: %#v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got = discovery.ResolveHosts(ctx, []string{"A", "B"}, func(context.Context, string) ([]string, error) {
		t.Error("lookup called after cancellation")
		return nil, nil
	})
	if len(got) != 2 || !errors.Is(got["a"].Err, context.Canceled) || !errors.Is(got["b"].Err, context.Canceled) {
		t.Fatalf("unexpected canceled host results: %#v", got)
	}
}
