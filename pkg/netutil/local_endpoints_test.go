package netutil

import (
	"net"
	"net/netip"
	"testing"
)

func TestLocalEndpointExclusionOwnershipAndWildcards(t *testing.T) {
	addresses := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:19253"), netip.MustParseAddrPort("[::]:19288")}
	first := RegisterLocalEndpoints(addresses)
	second := RegisterLocalEndpoints(addresses)
	defer first()
	defer second()
	addresses[0] = netip.MustParseAddrPort("127.0.0.2:19253")
	for _, address := range []string{"127.0.0.1:19253", "[::1]:19288"} {
		if GuardLocalProxyDial("tcp", address, nil) == nil {
			t.Fatalf("local proxy %s accepted", address)
		}
	}
	for _, address := range []string{"127.0.0.1:19254", "192.0.2.1:19253", "127.0.0.1:19288", "[2001:db8::1]:19288"} {
		if err := GuardLocalProxyDial("tcp", address, nil); err != nil {
			t.Fatalf("unrelated upstream %s rejected: %v", address, err)
		}
	}
	first()
	if GuardLocalProxyDial("tcp", "127.0.0.1:19253", nil) == nil {
		t.Fatal("one owner removed another's exclusion")
	}
	second()
	if err := GuardLocalProxyDial("tcp", "127.0.0.1:19253", nil); err != nil {
		t.Fatal("final owner leaked exclusion", err)
	}
	removeWildcard := RegisterLocalEndpoints([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:19254")})
	defer removeWildcard()
	if GuardLocalProxyDial("udp", "127.0.0.2:19254", nil) == nil {
		t.Fatal("IPv4 wildcard recurses through loopback")
	}
	addressesOnHost, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addressesOnHost {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil || !prefix.Addr().Is4() {
			continue
		}
		target := netip.AddrPortFrom(prefix.Addr(), 19254)
		if GuardLocalProxyDial("udp", target.String(), nil) == nil {
			t.Fatalf("wildcard recurses through host address %s", target)
		}
	}
}
