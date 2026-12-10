package adclient

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/ad/addns"
)

func TestWithSingleUseRaceLifecycleAndValidation(t *testing.T) {
	t.Parallel()

	client, err := NewAD(ADOptions{
		DNS: addns.Options{
			Domain:             "example.test",
			RecursionProbeZone: "external.test",
			Bootstrap:          []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")},
		},
		Protection: "gss_seal",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	// Reject pooled mode.
	if err := client.WithSingleUseRace(t.Context(), RaceOptions{Mode: RacePooled}, func(context.Context, *RaceClient) error {
		return nil
	}); !errors.Is(err, ErrInvalidRaceOptions) {
		t.Fatalf("pooled mode err = %v, want ErrInvalidRaceOptions", err)
	}

	// Reject nil client and nil callback.
	var nilClient *Client
	if err := nilClient.WithSingleUseRace(t.Context(), RaceOptions{}, func(context.Context, *RaceClient) error { return nil }); err == nil {
		t.Fatal("nil client succeeded")
	}
	if err := client.WithSingleUseRace(t.Context(), RaceOptions{}, nil); err == nil {
		t.Fatal("nil callback succeeded")
	}

	// Callback runs and racer is closed afterward even if ctx is canceled inside fn.
	ctx, cancel := context.WithCancel(t.Context())
	var captured *RaceClient
	sentinel := errors.New("callback failed")
	runErr := client.WithSingleUseRace(ctx, RaceOptions{MaxCandidates: 2}, func(_ context.Context, racer *RaceClient) error {
		captured = racer
		cancel()
		return sentinel
	})
	if !errors.Is(runErr, sentinel) {
		t.Fatalf("WithSingleUseRace err = %v, want %v", runErr, sentinel)
	}
	if captured == nil {
		t.Fatal("callback was not invoked")
	}
	// Verify racer was closed by WithSingleUseRace.
	captured.mu.Lock()
	closed := captured.closed
	captured.mu.Unlock()
	if !closed {
		t.Fatal("WithSingleUseRace did not close racer after callback")
	}

	// Panic inside fn still closes racer cleanly.
	var panickedRacer *RaceClient
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic to propagate")
			}
		}()
		_ = client.WithSingleUseRace(t.Context(), RaceOptions{MaxCandidates: 2}, func(_ context.Context, racer *RaceClient) error {
			panickedRacer = racer
			panic("boom")
		})
	}()
	if panickedRacer == nil {
		t.Fatal("panic callback was not invoked")
	}
	panickedRacer.mu.Lock()
	panickedClosed := panickedRacer.closed
	panickedRacer.mu.Unlock()
	if !panickedClosed {
		t.Fatal("WithSingleUseRace leaked racer after panic")
	}
}
