package osdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestConfiguredServersAreBoundedNumericBootstrapHints(t *testing.T) {
	got, err := Parse(strings.NewReader("# comment\nsearch example.test\nnameserver 127.0.0.53\nnameserver ::1\nnameserver 127.0.0.53 # duplicate\nnameserver fe80::1%eth0\n"))
	want := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.53:53"), netip.MustParseAddrPort("[::1]:53"), netip.MustParseAddrPort("[fe80::1%eth0]:53"),
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal(got, err)
	}
	for _, text := range []string{
		"", "nameserver\n", "nameserver host.example\n", "nameserver 0.0.0.0\n",
		"nameserver ff02::1\n", strings.Repeat(" ", maxBytes+1), strings.Repeat("x", 65537),
	} {
		if _, err := Parse(strings.NewReader(text)); err == nil {
			t.Fatal("invalid OS resolver configuration accepted")
		}
	}
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readFile(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got, err := readFile(t.Context(), path); err != nil || len(got) != 1 || got[0] != netip.MustParseAddrPort("192.0.2.1:53") {
		t.Fatal(got, err)
	}
}

func TestParseUniqueServerLimit(t *testing.T) {
	t.Parallel()

	var config strings.Builder
	for i := 1; i <= maxServers; i++ {
		fmt.Fprintf(&config, "nameserver 192.0.2.%d\n", i)
	}
	config.WriteString("nameserver ::ffff:192.0.2.1\n")
	got, err := Parse(strings.NewReader(config.String()))
	if err != nil || len(got) != maxServers || got[0] != netip.MustParseAddrPort("192.0.2.1:53") ||
		got[maxServers-1] != netip.MustParseAddrPort("192.0.2.128:53") {
		t.Fatalf("expected %d distinct servers in file order; got %v, %v", maxServers, got, err)
	}
	config.WriteString("nameserver 198.51.100.1\n")
	if got, err := Parse(strings.NewReader(config.String())); err == nil || got != nil {
		t.Fatalf("excess distinct server accepted: got %v, %v", got, err)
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
			if unpackErr := query.Unpack(buffer[:count]); unpackErr != nil {
				t.Error(unpackErr)
				return
			}
			response := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true},
				Questions: query.Questions,
			}
			switch query.Questions[0].Type { //nolint:exhaustive // This host lookup fixture serves only A and AAAA.
			case dnsmessage.TypeA:
				response.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}},
				}}
			case dnsmessage.TypeAAAA:
				response.Authorities = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Class: dnsmessage.ClassINET, TTL: 60},
					Body: &dnsmessage.SOAResource{
						NS:   dnsmessage.MustNewName("ns.example.test."),
						MBox: dnsmessage.MustNewName("hostmaster.example.test."), MinTTL: 60,
					},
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
	unreachable := errors.New("synthetic unreachable Windows IPv6 DNS default")
	for _, test := range []struct {
		name     string
		filtered bool
		handling dns.FamilyFailureHandling
	}{
		{name: "unfiltered liberal"},
		{name: "unfiltered strict", handling: dns.RejectPartial},
		{name: "filtered liberal", filtered: true},
		{name: "filtered strict", filtered: true, handling: dns.RejectPartial},
	} {
		t.Run(test.name, func(t *testing.T) {
			var servers []netip.AddrPort
			for _, server := range input {
				if !test.filtered || !isWindowsDNSPlaceholder(server.Addr()) {
					servers = append(servers, server)
				}
			}
			client, err := dns.New(dns.Options{
				Servers:      servers,
				HostPolicies: dns.HostPolicies{Application: dns.HostPolicy{OnFailure: test.handling}},
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					server, err := netip.ParseAddrPort(address)
					if err != nil {
						return nil, err
					}
					if isWindowsDNSPlaceholder(server.Addr()) {
						return nil, unreachable
					}
					return (&net.Dialer{}).DialContext(ctx, network, socket.LocalAddr().String())
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.LookupHost(t.Context(), "dc.example.test")
			if cleanup := client.Close(t.Context()); cleanup != nil {
				t.Fatal(cleanup)
			}
			if !test.filtered && test.handling == dns.RejectPartial {
				if !errors.Is(err, dns.ErrUnavailable) || len(result.Addresses) != 0 {
					t.Fatal("strict policy accepted incomplete host resolution", result, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(result.Addresses, []netip.Addr{netip.MustParseAddr("192.0.2.10")}) ||
				result.Canonical != "dc.example.test." || len(result.Answers) == 0 || result.Answers[0].Kind != dnsmessage.TypeA ||
				isWindowsDNSPlaceholder(result.Answers[0].Server.Addr()) {
				t.Fatal("working IPv4 result or its validated provenance lost", result, err)
			}
			if test.filtered {
				var negatives, summaries int
				for _, issue := range result.Issues {
					if issue.Kind != dnsmessage.TypeAAAA || issue.Cause == nil ||
						errors.Is(issue.Cause, unreachable) || errors.Is(issue.Cause, dns.ErrUnavailable) {
						t.Fatal("filtered Windows defaults left lookup failures", result.Issues)
					}
					switch issue.Stage {
					case "negative_evidence":
						if !issue.Server.IsValid() || isWindowsDNSPlaceholder(issue.Server.Addr()) {
							t.Fatal("NODATA evidence has invalid provenance", issue)
						}
						negatives++
					case "partial_family":
						summaries++
					default:
						t.Fatal("unexpected filtered lookup diagnostic", issue)
					}
				}
				if negatives != len(servers) || summaries != 1 || len(result.Answers) != 1+len(servers) {
					t.Fatal("filtered lookup lost validated NODATA evidence", result)
				}
				return
			}
			var placeholderFailure, partialFamily bool
			for _, issue := range result.Issues {
				if issue.Stage == "query" && issue.Kind == dnsmessage.TypeAAAA &&
					isWindowsDNSPlaceholder(issue.Server.Addr()) && errors.Is(issue.Cause, unreachable) {
					placeholderFailure = true
				}
				if issue.Stage == "partial_family" && issue.Kind == dnsmessage.TypeAAAA &&
					errors.Is(issue.Cause, dns.ErrUnavailable) && errors.Is(issue.Cause, unreachable) {
					partialFamily = true
				}
			}
			if !placeholderFailure || !partialFamily {
				t.Fatal("unfiltered Windows default failure diagnostics lost", result.Issues)
			}
		})
	}
}
