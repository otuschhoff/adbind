package listeners

import (
	"net"
	"net/netip"
	"testing"
)

type clientPolicyAddress string

func (address clientPolicyAddress) Network() string { return "test" }
func (address clientPolicyAddress) String() string  { return string(address) }

func TestEndpointClientPolicyBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, bind string
		allowed    []string
		peer       net.Addr
		want       bool
	}{
		{name: "default-v4", bind: "127.0.0.1:1053", peer: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, want: true},
		{name: "default-v6", bind: "[::1]:1053", peer: &net.UDPAddr{IP: net.ParseIP("::1")}, want: true},
		{name: "default-remote", bind: "127.0.0.1:1053", peer: &net.TCPAddr{IP: net.ParseIP("192.0.2.1")}},
		{name: "default-wildcard", bind: "0.0.0.0:1053", peer: &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}},
		{name: "wildcard-explicit", bind: "0.0.0.0:1053", allowed: []string{"127.0.0.1/32"}, peer: &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, want: true},
		{name: "v4-first", bind: "127.0.0.1:1053", allowed: []string{"192.0.2.0/24"}, peer: &net.UDPAddr{IP: net.ParseIP("192.0.2.0")}, want: true},
		{name: "v4-last", bind: "127.0.0.1:1053", allowed: []string{"192.0.2.0/24"}, peer: &net.TCPAddr{IP: net.ParseIP("192.0.2.255")}, want: true},
		{name: "v4-outside", bind: "127.0.0.1:1053", allowed: []string{"192.0.2.0/24"}, peer: &net.UDPAddr{IP: net.ParseIP("192.0.3.0")}},
		{name: "v4-mapped", bind: "127.0.0.1:1053", allowed: []string{"192.0.2.1/32"}, peer: clientPolicyAddress("[::ffff:192.0.2.1]:1234"), want: true},
		{name: "v6-match", bind: "[::1]:1053", allowed: []string{"2001:db8::/32"}, peer: &net.TCPAddr{IP: net.ParseIP("2001:db8::1")}, want: true},
		{name: "v6-outside", bind: "[::1]:1053", allowed: []string{"2001:db8::/32"}, peer: &net.TCPAddr{IP: net.ParseIP("2001:db9::1")}},
		{name: "mixed-second-prefix", bind: "[::1]:1053", allowed: []string{"192.0.2.0/24", "::1/128"}, peer: &net.UDPAddr{IP: net.ParseIP("::1")}, want: true},
		{name: "wrong-family", bind: "[::1]:1053", allowed: []string{"192.0.2.0/24"}, peer: &net.TCPAddr{IP: net.ParseIP("::1")}},
		{name: "nil", bind: "127.0.0.1:1053"},
		{name: "nil-tcp", bind: "127.0.0.1:1053", peer: (*net.TCPAddr)(nil)},
		{name: "nil-udp", bind: "127.0.0.1:1053", peer: (*net.UDPAddr)(nil)},
		{name: "missing-port", bind: "127.0.0.1:1053", peer: clientPolicyAddress("127.0.0.1")},
		{name: "invalid-ip", bind: "127.0.0.1:1053", peer: clientPolicyAddress("invalid:1234")},
	} {
		t.Run(test.name, func(t *testing.T) {
			endpoint := Endpoint{Address: netip.MustParseAddrPort(test.bind)}
			for _, prefix := range test.allowed {
				endpoint.AllowedClients = append(endpoint.AllowedClients, netip.MustParsePrefix(prefix))
			}
			if got := endpoint.Allows(test.peer); got != test.want {
				t.Fatalf("peer policy got=%t want=%t", got, test.want)
			}
		})
	}
}
