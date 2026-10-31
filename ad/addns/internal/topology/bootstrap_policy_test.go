package topology

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestBootstrapMethodValidationAndDisabledExplicitConfiguration(t *testing.T) {
	for _, methods := range [][]BootstrapMethod{{"unknown"}, {BootstrapOS, BootstrapOS}} {
		if _, err := bootstrapMethods(methods); !errors.Is(err, dns.ErrInvalidOptions) {
			t.Fatal("invalid method list accepted", methods, err)
		}
	}
	w := newTestWorld(t)
	owner := testOwner(t, w, func(options *Options) {
		options.Bootstrap = []netip.AddrPort{{}}
		options.BootstrapMethods = []BootstrapMethod{BootstrapOS}
		options.SystemServers = func(context.Context) ([]netip.AddrPort, error) {
			return []netip.AddrPort{testBootstrap}, nil
		}
	})
	if owner.control != nil {
		t.Fatal("disabled explicit bootstrap constructed a control owner")
	}
	if plan, err := owner.Ensure(t.Context()); err != nil || len(plan.Servers) != 1 {
		t.Fatal("disabled explicit configuration affected OS discovery", plan, err)
	}
}

func TestBootstrapMethodPolicy(t *testing.T) {
	cause := errors.New("synthetic OS bootstrap failure")
	for _, test := range []struct {
		name            string
		methods         []BootstrapMethod
		osError         error
		wantCalls       int
		wantUnavailable bool
	}{
		{name: "defaults"},
		{name: "empty", methods: []BootstrapMethod{}, wantUnavailable: true},
		{name: "explicit-only", methods: []BootstrapMethod{BootstrapExplicit}},
		{name: "os-only", methods: []BootstrapMethod{BootstrapOS}, wantCalls: 1},
		{name: "os-first", methods: []BootstrapMethod{BootstrapOS, BootstrapExplicit}, wantCalls: 1},
		{name: "fallback", methods: []BootstrapMethod{BootstrapOS, BootstrapExplicit}, osError: cause, wantCalls: 1},
		{name: "no-fallback", methods: []BootstrapMethod{BootstrapOS}, osError: cause, wantCalls: 1, wantUnavailable: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newTestWorld(t)
			calls := 0
			owner := testOwner(t, w, func(options *Options) {
				options.BootstrapMethods = test.methods
				options.SystemServers = func(context.Context) ([]netip.AddrPort, error) {
					calls++
					return []netip.AddrPort{testBootstrap}, test.osError
				}
			})
			if calls != 0 || w.count() != 0 {
				t.Fatal("construction did I/O")
			}
			if len(test.methods) != 0 {
				test.methods[0] = "mutated"
			}
			plan, err := owner.Ensure(t.Context())
			if errors.Is(err, dns.ErrUnavailable) != test.wantUnavailable || calls != test.wantCalls {
				t.Fatal("method preference or allowlist lost", plan, err, calls)
			}

			if !test.wantUnavailable && (err != nil || len(plan.Servers) != 1 || plan.Servers[0].Address == testBootstrap) {
				t.Fatal("bootstrap bypassed AD qualification", plan, err)
			}
			if test.osError != nil {
				state := owner.Snapshot()
				if len(state.Issues) == 0 || !errors.Is(state.Issues[0].Cause, cause) {
					t.Fatal("fallback error hidden", state)
				}
			}
		})
	}
}
