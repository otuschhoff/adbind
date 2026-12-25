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

func TestLoopGuardMappedRegistrationUnspecifiedTargetAndSocketPathControls(t *testing.T) {
	t.Parallel()

	var guard LoopGuard
	releaseMapped := guard.Register([]netip.AddrPort{netip.MustParseAddrPort("[::ffff:127.0.0.1]:19388")})
	defer releaseMapped()
	if guard.Control("tcp", "127.0.0.1:19388", nil) == nil {
		t.Fatal("IPv4-mapped registration did not block IPv4 target")
	}

	releaseWildcard := guard.Register([]netip.AddrPort{
		netip.MustParseAddrPort("0.0.0.0:19389"),
		netip.MustParseAddrPort("[::]:19390"),
	})
	defer releaseWildcard()
	if guard.Control("tcp", "0.0.0.0:19389", nil) == nil {
		t.Fatal("IPv4 unspecified target escaped wildcard exclusion")
	}
	if guard.Control("tcp", "[::]:19390", nil) == nil {
		t.Fatal("IPv6 unspecified target escaped wildcard exclusion")
	}

	for _, badPath := range []string{"/run/adbind\x00.sock", "/run/adbind\n.sock", "/run/adbind\r.sock", "/run/adbind\x1b.sock"} {
		if err := ValidateUnixSocketPath(badPath); err == nil {
			t.Fatalf("ValidateUnixSocketPath(%q) accepted control character", badPath)
		}
	}
}
