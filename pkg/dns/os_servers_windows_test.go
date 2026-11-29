package dns

import (
	"encoding/binary"
	"reflect"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func adapterDNSFixture(t *testing.T, ip [4]byte) *windows.IpAdapterDnsServerAdapter {
	t.Helper()
	address := &syscall.RawSockaddrAny{Addr: syscall.RawSockaddr{Family: windows.AF_INET}}
	// sockaddr_in starts its payload with the two port bytes, then the IPv4 address.
	if _, err := binary.Decode(ip[:], binary.BigEndian, address.Addr.Data[2:6]); err != nil {
		t.Fatal(err)
	}
	return &windows.IpAdapterDnsServerAdapter{Address: windows.SocketAddress{
		Sockaddr: address, SockaddrLength: int32(unsafe.Sizeof(syscall.RawSockaddrInet4{})),
	}}
}

func TestNativeAdapterDNSFiltersAndDeduplicates(t *testing.T) {
	ips := [][4]byte{{127, 0, 0, 1}, {0, 0, 0, 0}, {224, 0, 0, 1}, {169, 254, 1, 1}, {192, 0, 2, 1}, {192, 0, 2, 1}}
	adapter := &windows.IpAdapterAddresses{OperStatus: windows.IfOperStatusUp}
	tail := &windows.IpAdapterDnsServerAdapter{}
	adapter.FirstDnsServerAddress = tail
	tail.Next = adapterDNSFixture(t, [4]byte{192, 0, 2, 99})
	tail = tail.Next
	tail.Address.SockaddrLength = -1
	for _, ip := range ips {
		tail.Next = adapterDNSFixture(t, ip)
		tail = tail.Next
	}
	adapter.Next = &windows.IpAdapterAddresses{FirstDnsServerAddress: adapterDNSFixture(t, [4]byte{192, 0, 2, 2})}
	actual, err := collectAdapterDNS(adapter)
	if err != nil || !reflect.DeepEqual(actual, []string{"192.0.2.1"}) {
		t.Fatal("native DNS filtering changed", actual, err)
	}
}

func TestNativeAdapterDNSRejectsCyclicAndOversizedChains(t *testing.T) {
	for _, kind := range []string{"adapter-cycle", "address-cycle", "adapters-bound", "addresses-bound", "empty"} {
		t.Run(kind, func(t *testing.T) {
			first := &windows.IpAdapterAddresses{
				OperStatus:            windows.IfOperStatusUp,
				FirstDnsServerAddress: adapterDNSFixture(t, [4]byte{192, 0, 2, 1}),
			}
			switch kind {
			case "adapter-cycle":
				first.Next = first
			case "address-cycle":
				first.FirstDnsServerAddress.Next = first.FirstDnsServerAddress
			case "adapters-bound":
				tail := first
				for range 128 {
					tail.Next = &windows.IpAdapterAddresses{}
					tail = tail.Next
				}
			case "addresses-bound":
				tail := first.FirstDnsServerAddress
				for range 64 {
					tail.Next = adapterDNSFixture(t, [4]byte{192, 0, 2, 1})
					tail = tail.Next
				}
			case "empty":
				first.OperStatus = windows.IfOperStatusDown
			}
			if _, err := collectAdapterDNS(first); err == nil {
				t.Fatal("accepted unusable native DNS chain")
			}
		})
	}
}
