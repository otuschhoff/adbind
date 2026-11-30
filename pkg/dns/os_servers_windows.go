package dns

import (
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func loadOSDNSServers(appLogger *logging.Logger) []string {
	servers, err := adapterDNSServers()
	if err != nil {
		appLogger.Errorf("[DNS-SERVERS] Native adapter DNS discovery failed: %v", err)
	}
	return servers
}

func adapterDNSServers() ([]string, error) {
	const initialSize = 15 << 10
	const maxSize = 1 << 20
	// GetAdaptersAddresses writes a linked result into a single buffer. Use
	// a typed, aligned first record followed by storage for the rest. The
	// passed size conservatively excludes the first record's own storage.
	initial := new(struct {
		first windows.IpAdapterAddresses
		tail  [initialSize]byte
	})
	first, capacity := &initial.first, uint32(len(initial.tail))
	// Native links point into the backing allocation, including into the
	// opaque tail. Keep those addresses stable through traversal.
	var pin runtime.Pinner
	pin.Pin(first)
	defer pin.Unpin()
	size := capacity
	for attempts := 0; attempts < 3; attempts++ {
		if size == 0 || size > maxSize {
			return nil, errors.New("native adapter DNS buffer exceeds its bound")
		}
		if size > capacity {
			expanded := new(struct {
				first windows.IpAdapterAddresses
				tail  [maxSize]byte
			})
			first, capacity = &expanded.first, uint32(len(expanded.tail))
			pin.Pin(first)
		}
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_FRIENDLY_NAME,
			0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
		return collectAdapterDNS(first)
	}
	return nil, errors.New("native adapter DNS buffer did not settle within its retry bound")
}

func collectAdapterDNS(first *windows.IpAdapterAddresses) ([]string, error) {
	seenAdapters := make(map[*windows.IpAdapterAddresses]bool)
	seenServers := make(map[string]bool)
	var result []string
	for adapter := first; adapter != nil; adapter = adapter.Next {
		if seenAdapters[adapter] || len(seenAdapters) >= 128 {
			return nil, errors.New("native adapter chain is cyclic or exceeds its bound")
		}
		seenAdapters[adapter] = true
		if adapter.OperStatus != windows.IfOperStatusUp {
			continue
		}
		var err error
		result, err = appendAdapterDNS(result, seenServers, adapter.FirstDnsServerAddress)
		if err != nil {
			return nil, err
		}
	}
	if len(result) == 0 {
		return nil, errors.New("no active native adapter has a usable nonrecursive DNS server")
	}
	return result, nil
}

func appendAdapterDNS(result []string, seenServers map[string]bool, first *windows.IpAdapterDnsServerAdapter) ([]string, error) {
	seenAddresses := make(map[*windows.IpAdapterDnsServerAdapter]bool)
	for server := first; server != nil; server = server.Next {
		if seenAddresses[server] || len(seenAddresses) >= 64 {
			return nil, errors.New("native adapter DNS chain is cyclic or exceeds its bound")
		}
		seenAddresses[server] = true
		if server.Address.Sockaddr == nil || server.Address.SockaddrLength <= 0 {
			continue
		}
		address := server.Address.IP()
		if address == nil || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() ||
			address.IsLinkLocalUnicast() {
			continue
		}
		text := address.String()
		if seenServers[text] {
			continue
		}
		seenServers[text] = true
		result = append(result, text)
		if len(result) > 64 {
			return nil, errors.New("native DNS server set exceeds its bound")
		}
	}
	return result, nil
}
