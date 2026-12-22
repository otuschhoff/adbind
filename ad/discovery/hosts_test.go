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

	// Single-host fast path and nil context/lookup safety.
	single := discovery.ResolveHosts(t.Context(), []string{"Solo.Example.Test"}, func(context.Context, string) ([]string, error) {
		return []string{"192.0.2.9"}, nil
	})
	if len(single) != 1 || !slices.Equal(single["solo.example.test"].Addresses, []string{"192.0.2.9"}) {
		t.Fatalf("unexpected single host result: %#v", single)
	}
	nilLookup := discovery.ResolveHosts(t.Context(), []string{"a.example.test"}, nil)
	if !errors.Is(nilLookup["a.example.test"].Err, discovery.ErrInvalidOptions) {
		t.Fatalf("expected ErrInvalidOptions for nil lookup, got %#v", nilLookup)
	}
	var nilCtx context.Context
	nilCtxRes := discovery.ResolveHosts(nilCtx, []string{"a.example.test"}, func(context.Context, string) ([]string, error) {
		t.Error("lookup called with nil context")
		return nil, nil
	})
	if !errors.Is(nilCtxRes["a.example.test"].Err, discovery.ErrInvalidOptions) {
		t.Fatalf("expected ErrInvalidOptions for nil ctx, got %#v", nilCtxRes)
	}
}

func TestNilLocatorMethodsSafe(t *testing.T) {
	t.Parallel()
	var loc *discovery.Locator
	if _, err := loc.Locate(t.Context(), discovery.Request{}); !errors.Is(err, discovery.ErrClosed) {
		t.Fatalf("nil Locate err = %v, want ErrClosed", err)
	}
	if _, err := loc.Snapshot(discovery.RoleLDAP); !errors.Is(err, discovery.ErrClosed) {
		t.Fatalf("nil Snapshot err = %v, want ErrClosed", err)
	}
	if _, err := loc.BeginAttempt(discovery.Endpoint{}); !errors.Is(err, discovery.ErrClosed) {
		t.Fatalf("nil BeginAttempt err = %v, want ErrClosed", err)
	}
	if err := loc.FinishAttempt(discovery.Attempt{}, nil); !errors.Is(err, discovery.ErrInvalidAttempt) {
		t.Fatalf("nil FinishAttempt err = %v, want ErrInvalidAttempt", err)
	}
	if inv := loc.Inventory(); !inv.Closed {
		t.Fatalf("nil Inventory = %+v, want Closed=true", inv)
	}
	var nilCtx context.Context
	if err := loc.Close(nilCtx); err != nil {
		t.Fatalf("nil Close err = %v, want nil", err)
	}
}
