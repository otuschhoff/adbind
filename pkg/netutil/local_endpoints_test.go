package netutil

import (
	"net"
	"net/netip"
	"testing"
)

func TestLoopGuardIsolationAndNil(t *testing.T) {
	t.Parallel()
	const target = "127.0.0.1:19253"
	endpoints := []netip.AddrPort{netip.MustParseAddrPort(target)}
	var guarded, other LoopGuard
	var absent *LoopGuard
	release := guarded.Register(endpoints)
	defer release()
	absent.Register(endpoints)()
	if guarded.Control("tcp", "[::ffff:127.0.0.1]:19253", nil) == nil {
		t.Fatal("IPv4-mapped target escaped exclusion")
	}
	for _, guard := range []*LoopGuard{&other, absent} {
		if err := guard.Control("tcp", target, nil); err != nil {
			t.Fatalf("unrelated guard rejected target: %v", err)
		}
	}
}

func TestLocalEndpointExclusionOwnershipAndWildcards(t *testing.T) {
	addresses := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:19253"), netip.MustParseAddrPort("[::]:19288")}
	var guard LoopGuard
	first := guard.Register(addresses)
	second := guard.Register(addresses)
	defer first()
	defer second()
	addresses[0] = netip.MustParseAddrPort("127.0.0.2:19253")
	for _, address := range []string{"127.0.0.1:19253", "[::1]:19288"} {
		if guard.Control("tcp", address, nil) == nil {
			t.Fatalf("local proxy %s accepted", address)
		}
	}
	for _, address := range []string{"127.0.0.1:19254", "192.0.2.1:19253", "127.0.0.1:19288", "[2001:db8::1]:19288"} {
		if err := guard.Control("tcp", address, nil); err != nil {
			t.Fatalf("unrelated upstream %s rejected: %v", address, err)
		}
	}
	first()
	first()
	if guard.Control("tcp", "127.0.0.1:19253", nil) == nil {
		t.Fatal("one owner removed another's exclusion")
	}
	second()
	if err := guard.Control("tcp", "127.0.0.1:19253", nil); err != nil {
		t.Fatal("final owner leaked exclusion", err)
	}
	removeWildcard := guard.Register([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:19254")})
	defer removeWildcard()
	if guard.Control("udp", "127.0.0.2:19254", nil) == nil {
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
		if guard.Control("udp", target.String(), nil) == nil {
			t.Fatalf("wildcard recurses through host address %s", target)
		}
	}
}
