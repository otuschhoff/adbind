package addns_test

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns"
)

func TestParseBootstrap(t *testing.T) {
	t.Parallel()

	if got, err := addns.ParseBootstrap(nil); err != nil || got != nil {
		t.Fatalf("ParseBootstrap(nil) = (%v, %v), want (nil, nil)", got, err)
	}

	got, err := addns.ParseBootstrap([]string{
		"192.0.2.53",
		"192.0.2.54:5353",
		"2001:db8::53",
		"[2001:db8::54]:5353",
	})
	if err != nil {
		t.Fatalf("ParseBootstrap valid: %v", err)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.53:53"),
		netip.MustParseAddrPort("192.0.2.54:5353"),
		netip.MustParseAddrPort("[2001:db8::53]:53"),
		netip.MustParseAddrPort("[2001:db8::54]:5353"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseBootstrap = %v, want %v", got, want)
	}

	for _, bad := range []string{
		"",
		" 192.0.2.53",
		"192.0.2.53 ",
		"dns.example.test",
		"192.0.2.53:0",
		"[2001:db8::1]:0",
		"0.0.0.0",
		"0.0.0.0:53",
		"::",
		"[::]:53",
		"224.0.0.251",
		"224.0.0.251:5353",
		"ff02::fb",
		"[ff02::fb]:5353",
		"::ffff:0.0.0.0",
		"[::ffff:0.0.0.0]:53",
		"::ffff:224.0.0.251",
		"[::ffff:224.0.0.251]:53",
	} {
		if _, parseErr := addns.ParseBootstrap([]string{bad}); !errors.Is(parseErr, addns.ErrInvalidOptions) {
			t.Fatalf("ParseBootstrap(%q) err = %v, want ErrInvalidOptions", bad, parseErr)
		}
	}
}

func TestNilClientAndResolutionErrorSafe(t *testing.T) {
	t.Parallel()

	var client *addns.Client
	if _, err := client.Query(t.Context(), "dc.example.test", dnsmessage.TypeA); !errors.Is(err, addns.ErrClosed) {
		t.Fatalf("nil Query err = %v, want ErrClosed", err)
	}
	if _, err := client.LookupHost(t.Context(), "dc.example.test"); !errors.Is(err, addns.ErrClosed) {
		t.Fatalf("nil LookupHost err = %v, want ErrClosed", err)
	}
	if _, err := client.LookupSRV(t.Context(), "_ldap._tcp.example.test"); !errors.Is(err, addns.ErrClosed) {
		t.Fatalf("nil LookupSRV err = %v, want ErrClosed", err)
	}
	if _, err := client.Refresh(t.Context()); !errors.Is(err, addns.ErrClosed) {
		t.Fatalf("nil Refresh err = %v, want ErrClosed", err)
	}
	if snap := client.Snapshot(); !snap.Closed {
		t.Fatalf("nil Snapshot = %+v, want Closed=true", snap)
	}
	if diag := client.Diagnose(t.Context(), errors.New("boom")); diag.Skip != addns.DiagnosticClosed {
		t.Fatalf("nil Diagnose skip = %q, want %q", diag.Skip, addns.DiagnosticClosed)
	}
	var nilCtx context.Context
	if err := client.Close(nilCtx); err != nil {
		t.Fatalf("nil Close err = %v, want nil", err)
	}

	var resErr *addns.ResolutionError
	if resErr.Error() == "" || resErr.Unwrap() != nil || resErr.Details().Kind != addns.FailureInvalid {
		t.Fatalf("nil ResolutionError methods unexpected: err=%q unwrap=%v details=%+v", resErr.Error(), resErr.Unwrap(), resErr.Details())
	}
}
