package osdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/dns"
	"golang.org/x/net/dns/dnsmessage"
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

func TestWindowsDNSPlaceholderClassification(t *testing.T) {
	for _, text := range []string{
		"fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3", "fec0:0:0:ffff::1%12",
	} {
		if !isWindowsDNSPlaceholder(netip.MustParseAddr(text)) {
			t.Fatal("Windows default DNS address retained", text)
		}
	}
	for _, text := range []string{
		"192.0.2.53", "::1", "2001:db8::53", "fd00::53", "fe80::53%12",
		"fec0:0:0:ffff::", "fec0:0:0:ffff::4", "fec0::53",
	} {
		if isWindowsDNSPlaceholder(netip.MustParseAddr(text)) {
			t.Fatal("non-placeholder DNS address discarded", text)
		}
	}
}

func TestWindowsDNSDefaultsDoNotPoisonIPv4OnlyHostLookup(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		if err := socket.Close(); err != nil {
			t.Error(err)
		}
		<-done
	})
	go func() {
		defer close(done)
		buffer := make([]byte, 65535)
		for {
			count, peer, err := socket.ReadFrom(buffer)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			var query dnsmessage.Message
			if err := query.Unpack(buffer[:count]); err != nil {
				t.Error(err)
				return
			}
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true},
				Questions: query.Questions}
			switch query.Questions[0].Type {
			case dnsmessage.TypeA:
				response.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}},
				}}
			case dnsmessage.TypeAAAA:
				response.Authorities = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Class: dnsmessage.ClassINET, TTL: 60},
					Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example.test."),
						MBox: dnsmessage.MustNewName("hostmaster.example.test."), MinTTL: 60},
				}}
			default:
				t.Error("unexpected DNS question", query.Questions[0])
				return
			}
			body, err := response.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := socket.WriteTo(body, peer); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	input := []netip.AddrPort{
		netip.MustParseAddrPort("[fec0:0:0:ffff::1]:53"),
		netip.MustParseAddrPort("[fec0:0:0:ffff::2]:53"),
		netip.MustParseAddrPort("[fec0:0:0:ffff::3]:53"),
		netip.MustParseAddrPort("192.0.2.1:53"),
		netip.MustParseAddrPort("192.0.2.2:53"),
		netip.MustParseAddrPort("192.0.2.3:53"),
	}
	for _, filtered := range []bool{false, true} {
		var servers []netip.AddrPort
		for _, server := range input {
			if !filtered || !isWindowsDNSPlaceholder(server.Addr()) {
				servers = append(servers, server)
			}
		}
		client, err := dns.New(dns.Options{Servers: servers,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				server, err := netip.ParseAddrPort(address)
				if err != nil {
					return nil, err
				}
				if isWindowsDNSPlaceholder(server.Addr()) {
					return nil, errors.New("synthetic unreachable Windows IPv6 DNS default")
				}
				return (&net.Dialer{}).DialContext(ctx, network, socket.LocalAddr().String())
			}})
		if err != nil {
			t.Fatal(err)
		}
		result, err := client.LookupHost(t.Context(), "dc.example.test")
		if cleanup := client.Close(t.Context()); cleanup != nil {
			t.Fatal(cleanup)
		}
		if !filtered {
			if !errors.Is(err, dns.ErrUnavailable) || len(result.Addresses) != 0 {
				t.Fatal("unfiltered Windows defaults did not reproduce the failure", result, err)
			}
		} else if err != nil || !reflect.DeepEqual(result.Addresses, []netip.Addr{netip.MustParseAddr("192.0.2.10")}) {
			t.Fatal("filtered Windows defaults prevented complete IPv4-only lookup", result, err)
		}
	}
}
