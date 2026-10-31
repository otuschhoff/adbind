package topology

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestOSBootstrapIsLazyReReadAndQualified(t *testing.T) {
	w := newTestWorld(t)
	calls := 0
	current := testBootstrap
	owner := testOwner(t, w, func(options *Options) {
		options.Bootstrap = nil
		options.SystemServers = func(context.Context) ([]netip.AddrPort, error) {
			calls++
			return []netip.AddrPort{current}, nil
		}
	})
	if calls != 0 || owner.control != nil || w.count() != 0 {
		t.Fatal("construction read OS configuration or started DNS work")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := owner.Ensure(ctx); !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatal("canceled preflight read OS configuration", err)
	}
	plan, err := owner.Ensure(t.Context())
	if err != nil || calls != 1 || len(plan.Servers) != 1 || plan.Servers[0].Address == testBootstrap {
		t.Fatal("bootstrap bypassed AD discovery/qualification", plan, err)
	}
	current = netip.MustParseAddrPort("192.0.2.201:53")
	w.advance(11 * time.Second)
	_, _ = owner.Refresh(t.Context())
	if calls != 2 {
		t.Fatal("topology refresh did not reread OS configuration")
	}
	if state := owner.control.Snapshot(); len(state.Servers) != 1 || state.Servers[0].Server != current {
		t.Fatal("OS bootstrap replacement was not wired to the control client", state)
	}
}

func TestOSBootstrapErrorsAreObservableAndCloseIsIdleSafe(t *testing.T) {
	cause := errors.New("synthetic OS resolver failure")
	w := newTestWorld(t)
	owner := testOwner(t, w, func(options *Options) {
		options.Bootstrap = nil
		options.SystemServers = func(context.Context) ([]netip.AddrPort, error) { return nil, cause }
	})
	if _, err := owner.Ensure(t.Context()); !errors.Is(err, cause) || !errors.Is(err, dns.ErrUnavailable) {
		t.Fatal("OS configuration failure was hidden", err)
	}
	if state := owner.Snapshot(); !errors.Is(state.LastError, cause) || len(state.Issues) != 1 || state.Issues[0].Stage != "bootstrap" {
		t.Fatal("OS configuration error was not retained in topology diagnostics", state)
	}
	if w.count() != 0 {
		t.Fatal("OS configuration failure used an implicit fallback server")
	}
}
