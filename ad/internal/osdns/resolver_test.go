package osdns

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestConfiguredServersAreBoundedNumericBootstrapHints(t *testing.T) {
	got, err := Parse(strings.NewReader("# comment\nsearch example.test\nnameserver 127.0.0.53\nnameserver ::1\nnameserver 127.0.0.53 # duplicate\nnameserver fe80::1%eth0\n"))
	want := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[::1]:53"), netip.MustParseAddrPort("[fe80::1%eth0]:53"),
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal(got, err)
	}
	for _, text := range []string{"", "nameserver\n", "nameserver host.example\n", "nameserver 0.0.0.0\n",
		"nameserver ff02::1\n", strings.Repeat(" ", maxBytes+1), strings.Repeat("x", 65537)} {
		if _, err := Parse(strings.NewReader(text)); err == nil {
			t.Fatal("invalid OS resolver configuration accepted")
		}
	}
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver 192.0.2.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readFile(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := readFile(t.Context(), path); err != nil {
		t.Fatal(err)
	}
}
