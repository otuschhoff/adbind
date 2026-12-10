package addns_test

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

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
		if _, err := addns.ParseBootstrap([]string{bad}); !errors.Is(err, addns.ErrInvalidOptions) {
			t.Fatalf("ParseBootstrap(%q) err = %v, want ErrInvalidOptions", bad, err)
		}
	}
}
