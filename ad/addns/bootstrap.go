package addns

import (
	"fmt"
	"net/netip"
	"strings"
)

// BootstrapMethod selects a source of control-plane DNS servers.
type BootstrapMethod string

// Supported sources for DNS bootstrap.
const (
	BootstrapExplicit BootstrapMethod = "explicit"
	BootstrapOS       BootstrapMethod = "os"

	defaultDNSPort uint16 = 53
)

// ParseBootstrap parses IP or IP:port bootstrap DNS server strings into
// validated netip.AddrPort values (defaulting to port 53 when omitted). It
// rejects empty/whitespace-padded entries, hostnames, port 0, unspecified
// addresses (0.0.0.0 / ::), and multicast addresses.
func ParseBootstrap(servers []string) ([]netip.AddrPort, error) {
	if len(servers) == 0 {
		return nil, nil
	}
	parsed := make([]netip.AddrPort, 0, len(servers))
	for _, raw := range servers {
		ap, err := parseBootstrapServer(raw)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, ap)
	}
	return parsed, nil
}

func parseBootstrapServer(raw string) (netip.AddrPort, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return netip.AddrPort{}, fmt.Errorf("%w: invalid bootstrap DNS server %q", ErrInvalidOptions, raw)
	}
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		addr, addrErr := netip.ParseAddr(raw)
		if addrErr != nil {
			return netip.AddrPort{}, fmt.Errorf("%w: invalid bootstrap DNS server %q", ErrInvalidOptions, raw)
		}
		ap = netip.AddrPortFrom(addr, defaultDNSPort)
	}
	addr := ap.Addr().Unmap()
	if !ap.IsValid() || ap.Port() == 0 || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.AddrPort{}, fmt.Errorf("%w: disallowed bootstrap DNS server %q", ErrInvalidOptions, raw)
	}
	return ap, nil
}
