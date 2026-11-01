package osdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

func Servers(ctx context.Context) ([]netip.AddrPort, error) {
	size := uint32(15 << 10)
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if size == 0 || size > maxBytes {
			return nil, errors.New("OS DNS adapter buffer exceeds its bound")
		}
		buffer := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_FRIENDLY_NAME,
			0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("OS DNS adapters: %w", err)
		}
		servers, err := adapterServers(first)
		runtime.KeepAlive(buffer)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return servers, nil
	}
	return nil, errors.New("OS DNS adapter buffer did not settle")
}

func adapterServers(first *windows.IpAdapterAddresses) ([]netip.AddrPort, error) {
	seenAdapters := make(map[*windows.IpAdapterAddresses]bool)
	var result []netip.AddrPort
	for adapter := first; adapter != nil; adapter = adapter.Next {
		if seenAdapters[adapter] || len(seenAdapters) >= 128 {
			return nil, errors.New("OS DNS adapter chain is cyclic or exceeds its bound")
		}
		seenAdapters[adapter] = true
		if adapter.OperStatus != windows.IfOperStatusUp {
			continue
		}
		seen := make(map[*windows.IpAdapterDnsServerAdapter]bool)
		for server := adapter.FirstDnsServerAddress; server != nil; server = server.Next {
			if seen[server] || len(seen) >= 64 {
				return nil, errors.New("OS DNS address chain is cyclic or exceeds its bound")
			}
			seen[server] = true
			if server.Address.Sockaddr == nil {
				continue
			}
			address, ok := netip.AddrFromSlice(server.Address.IP())
			if !ok || address.IsUnspecified() || address.IsMulticast() || isWindowsDNSPlaceholder(address) {
				continue
			}
			if address.Is6() && address.IsLinkLocalUnicast() {
				raw := (*windows.RawSockaddrInet6)(unsafe.Pointer(server.Address.Sockaddr))
				if raw.Scope_id == 0 {
					continue
				}
				address = address.WithZone(strconv.FormatUint(uint64(raw.Scope_id), 10))
			}
			endpoint := netip.AddrPortFrom(address.Unmap(), 53)
			if !slices.Contains(result, endpoint) {
				result = append(result, endpoint)
			}
			if len(result) > maxServers {
				return nil, errors.New("OS DNS server set exceeds its bound")
			}
		}
	}
	if len(result) == 0 {
		return nil, errors.New("no active OS adapter has DNS servers")
	}
	return result, nil
}
