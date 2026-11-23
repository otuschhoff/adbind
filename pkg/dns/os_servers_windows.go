package dns

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func loadOSDNSServers() []string {
	servers, err := adapterDNSServers()
	if err != nil {
		logging.Errorf("[DNS-SERVERS] Native adapter DNS discovery failed: %v", err)
	}
	return servers
}

func adapterDNSServers() ([]string, error) {
	size := uint32(15 << 10)
	var buffer []byte
	var first *windows.IpAdapterAddresses
	for attempts := 0; attempts < 3; attempts++ {
		if size == 0 || size > 1<<20 {
			return nil, errors.New("native adapter DNS buffer exceeds its bound")
		}
		buffer = make([]byte, size)
		first = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_FRIENDLY_NAME,
			0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
		servers, err := collectAdapterDNS(first)
		runtime.KeepAlive(buffer)
		return servers, err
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
		if server.Address.Sockaddr == nil {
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
