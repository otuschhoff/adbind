package dns_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestNormalizeHostname(t *testing.T) {
	t.Parallel()

	valid := []struct {
		in   string
		want string
	}{
		{"Example.COM", "example.com"},
		{"DC01.Example.Test.", "dc01.example.test"},
		{"a-b.c-1.example", "a-b.c-1.example"},
		{strings.Repeat("a", 63) + ".test", strings.Repeat("a", 63) + ".test"},
	}
	for _, tc := range valid {
		got, err := dns.NormalizeHostname(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeHostname(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"example.com..",
		"127.0.0.1",
		"192.0.2.1.",
		"::1",
		"2001:db8::1",
		"-bad.example.com",
		"bad-.example.com",
		"a..b.example.com",
		"has_underscore.example.com",
		"has space.example.com",
		" example.com",
		strings.Repeat("a", 64) + ".test",
		strings.Repeat("a.", 128) + "com", // > 253
	}
	for _, raw := range invalid {
		if got, err := dns.NormalizeHostname(raw); !errors.Is(err, dns.ErrInvalidOptions) {
			t.Fatalf("NormalizeHostname(%q) = (%q, %v), want ErrInvalidOptions", raw, got, err)
		}
	}
}

func TestNilClientAndFailureSafe(t *testing.T) {
	t.Parallel()

	var client *dns.Client
	if err := client.SetServers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}); !errors.Is(err, dns.ErrClosed) {
		t.Fatalf("nil SetServers err = %v, want ErrClosed", err)
	}
	if snap := client.Snapshot(); !snap.Closed {
		t.Fatalf("nil Snapshot = %+v, want Closed=true", snap)
	}
	if _, err := client.Query(t.Context(), "dc.example.test", dnsmessage.TypeA); !errors.Is(err, dns.ErrClosed) {
		t.Fatalf("nil Query err = %v, want ErrClosed", err)
	}
	if _, err := client.LookupHost(t.Context(), "dc.example.test"); !errors.Is(err, dns.ErrClosed) {
		t.Fatalf("nil LookupHost err = %v, want ErrClosed", err)
	}
	if _, err := client.LookupSRV(t.Context(), "_ldap._tcp.example.test"); !errors.Is(err, dns.ErrClosed) {
		t.Fatalf("nil LookupSRV err = %v, want ErrClosed", err)
	}
	var nilCtx context.Context
	if err := client.Close(nilCtx); err != nil {
		t.Fatalf("nil Close err = %v, want nil", err)
	}

	var failure *dns.Failure
	if failure.Error() == "" || failure.Unwrap() != nil {
		t.Fatalf("nil Failure methods unexpected: err=%q unwrap=%v", failure.Error(), failure.Unwrap())
	}
}
