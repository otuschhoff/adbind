package osdns

import (
	"net/netip"
	"reflect"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func adapterDNSFixture(text string, scope uint32) *windows.IpAdapterDnsServerAdapter {
	address := netip.MustParseAddr(text)
	raw := new(syscall.RawSockaddrAny)
	var length int32
	if address.Is4() {
		value := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw)) // #nosec G103 -- Initialize the IPv4 view of the socket fixture.
		*value = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: address.As4()}
		length = int32(unsafe.Sizeof(*value))
	} else {
		value := (*windows.RawSockaddrInet6)(unsafe.Pointer(raw)) // #nosec G103 -- Initialize the IPv6 view of the socket fixture.
		*value = windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: address.As16(), Scope_id: scope}
		length = int32(unsafe.Sizeof(*value))
	}
	return &windows.IpAdapterDnsServerAdapter{Address: windows.SocketAddress{Sockaddr: raw, SockaddrLength: length}}
}

func TestAdapterServersIgnoreLegacyWindowsDNSDefaults(t *testing.T) {
	first := &windows.IpAdapterAddresses{OperStatus: windows.IfOperStatusUp}
	var tail *windows.IpAdapterDnsServerAdapter
	for _, address := range []string{
		"fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3",
		"192.0.2.1", "192.0.2.2", "192.0.2.1", "2001:db8::53", "fd00::53",
		"0.0.0.0", "::", "ff02::1", "fe80::53",
	} {
		server := adapterDNSFixture(address, 0)
		if tail == nil {
			first.FirstDnsServerAddress = server
		} else {
			tail.Next = server
		}
		tail = server
	}
	if tail == nil {
		t.Fatal("empty adapter fixture")
	}
	tail.Next = adapterDNSFixture("fe80::53", 12)
	first.Next = &windows.IpAdapterAddresses{
		OperStatus:            windows.IfOperStatusDown,
		FirstDnsServerAddress: adapterDNSFixture("192.0.2.3", 0),
	}
	actual, err := adapterServers(first)
	runtime.KeepAlive(first)
	want := []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53"),
		netip.MustParseAddrPort("[2001:db8::53]:53"), netip.MustParseAddrPort("[fd00::53]:53"),
		netip.MustParseAddrPort("[fe80::53%12]:53"),
	}
	if err != nil || !reflect.DeepEqual(actual, want) {
		t.Fatal("Windows DNS bootstrap filtering changed", actual, err)
	}
}

func TestAdapterServersRejectPlaceholderOnlyConfiguration(t *testing.T) {
	first := &windows.IpAdapterAddresses{OperStatus: windows.IfOperStatusUp}
	first.FirstDnsServerAddress = adapterDNSFixture("fec0:0:0:ffff::1", 0)
	first.FirstDnsServerAddress.Next = adapterDNSFixture("fec0:0:0:ffff::2", 0)
	first.FirstDnsServerAddress.Next.Next = adapterDNSFixture("fec0:0:0:ffff::3", 0)
	servers, err := adapterServers(first)
	runtime.KeepAlive(first)
	if err == nil || len(servers) != 0 {
		t.Fatal("placeholder-only adapter became a usable bootstrap", servers, err)
	}
}
