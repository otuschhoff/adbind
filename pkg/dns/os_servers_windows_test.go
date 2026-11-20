package dns

import (
	"reflect"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func adapterDNSFixture(ip [4]byte) *windows.IpAdapterDnsServerAdapter {
	address := new(syscall.RawSockaddrAny)
	ipv4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(address))
	*ipv4 = syscall.RawSockaddrInet4{Family: windows.AF_INET, Addr: ip}
	return &windows.IpAdapterDnsServerAdapter{Address: windows.SocketAddress{
		Sockaddr: address, SockaddrLength: int32(unsafe.Sizeof(*ipv4)),
	}}
}

func TestNativeAdapterDNSFiltersAndDeduplicates(t *testing.T) {
	ips := [][4]byte{{127, 0, 0, 1}, {0, 0, 0, 0}, {224, 0, 0, 1}, {169, 254, 1, 1}, {192, 0, 2, 1}, {192, 0, 2, 1}}
	adapter := &windows.IpAdapterAddresses{OperStatus: windows.IfOperStatusUp}
	tail := &windows.IpAdapterDnsServerAdapter{}
	adapter.FirstDnsServerAddress = tail
	for _, ip := range ips {
		tail.Next = adapterDNSFixture(ip)
		tail = tail.Next
	}
	adapter.Next = &windows.IpAdapterAddresses{FirstDnsServerAddress: adapterDNSFixture([4]byte{192, 0, 2, 2})}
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
				FirstDnsServerAddress: adapterDNSFixture([4]byte{192, 0, 2, 1}),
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
					tail.Next = adapterDNSFixture([4]byte{192, 0, 2, 1})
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
