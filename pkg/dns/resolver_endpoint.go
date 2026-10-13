package dns

import (
	"context"
	"net"
	"strings"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

// resolverForServer creates a DNS resolver for a specific nameserver.
func resolverForServer(server string) *net.Resolver {
	addr := normalizeDNSServerEndpoint(server, "53")
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: LookupTimeout, Control: netutil.GuardLocalProxyDial}
			return dialer.DialContext(ctx, network, addr)
		},
	}
}

func filterDialableDNSServers(servers []string) []string {
	return filterDialableDNSServersWithProbe(servers, hasIPv6Interfaces)
}

func filterDialableDNSServersWithProbe(servers []string, probe func() bool) []string {
	if len(servers) == 0 {
		return nil
	}

	allowIPv6 := probe()
	filtered := make([]string, 0, len(servers))
	for _, server := range servers {
		host := extractDNSHost(server)
		if host == "" {
			continue
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil && !allowIPv6 {
			continue
		}
		filtered = append(filtered, server)
	}
	return filtered
}

func extractDNSHost(server string) string {
	trimmed := strings.TrimSpace(server)
	if trimmed == "" {
		return ""
	}

	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(host, "[]")
	}

	return strings.Trim(trimmed, "[]")
}

func hasIPv6Interfaces() bool {
	ipv6DetectOnce.Do(func() {
		hasIPv6Cached = detectHasIPv6Interfaces()
	})
	return hasIPv6Cached
}

func detectHasIPv6Interfaces() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true
	}

	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip == nil || ip.To4() != nil || ip.IsLoopback() {
				continue
			}
			return true
		}
	}

	return false
}

func normalizeDNSServerEndpoint(server, defaultPort string) string {
	trimmed := strings.TrimSpace(server)
	if trimmed == "" {
		return net.JoinHostPort("", defaultPort)
	}

	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if port == "" {
			port = defaultPort
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), port)
	}

	bare := strings.Trim(trimmed, "[]")
	if ip := net.ParseIP(bare); ip != nil {
		return net.JoinHostPort(bare, defaultPort)
	}

	return net.JoinHostPort(trimmed, defaultPort)
}
