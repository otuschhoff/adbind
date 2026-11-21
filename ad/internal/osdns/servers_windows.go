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

// Servers returns DNS bootstrap hints from active Windows adapters.
func Servers(ctx context.Context) ([]netip.AddrPort, error) {
	size := uint32(15 << 10)
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err //nolint:wrapcheck // Preserve the original cancellation error.
		}
		if size == 0 || size > maxBytes {
			return nil, errors.New("OS DNS adapter buffer exceeds its bound")
		}
		buffer := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0])) // #nosec G103 -- The Win32 API fills this caller-owned buffer.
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
			return nil, err //nolint:wrapcheck // Discard the result and preserve the original cancellation error.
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
		var err error
		result, err = appendAdapterServers(result, adapter.FirstDnsServerAddress)
		if err != nil {
			return nil, err
		}
	}
	if len(result) == 0 {
		return nil, errors.New("no active OS adapter has DNS servers")
	}
	return result, nil
}

func appendAdapterServers(result []netip.AddrPort, first *windows.IpAdapterDnsServerAdapter) ([]netip.AddrPort, error) {
	seen := make(map[*windows.IpAdapterDnsServerAdapter]bool)
	for server := first; server != nil; server = server.Next {
		if seen[server] || len(seen) >= 64 {
			return nil, errors.New("OS DNS address chain is cyclic or exceeds its bound")
		}
		seen[server] = true
		endpoint := adapterEndpoint(server.Address)
		if !endpoint.IsValid() || slices.Contains(result, endpoint) {
			continue
		}
		result = append(result, endpoint)
		if len(result) > maxServers {
			return nil, errors.New("OS DNS server set exceeds its bound")
		}
	}
	return result, nil
}

func adapterEndpoint(socket windows.SocketAddress) netip.AddrPort {
	if socket.Sockaddr == nil {
		return netip.AddrPort{}
	}
	address, ok := netip.AddrFromSlice(socket.IP())
	if !ok || address.IsUnspecified() || address.IsMulticast() || isWindowsDNSPlaceholder(address) {
		return netip.AddrPort{}
	}
	if address.Is6() && address.IsLinkLocalUnicast() {
		raw := (*windows.RawSockaddrInet6)(unsafe.Pointer(socket.Sockaddr)) // #nosec G103 -- IP checked the native address family and length.
		if raw.Scope_id == 0 {
			return netip.AddrPort{}
		}
		address = address.WithZone(strconv.FormatUint(uint64(raw.Scope_id), 10))
	}
	return netip.AddrPortFrom(address.Unmap(), 53)
}
