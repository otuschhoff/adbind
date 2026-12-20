package netutil

import (
	"errors"
	"fmt"
	"net"
)

const ipv4RouteProbeAddress = "8.8.8.8:80"

// IsValidIP returns true if s is a valid IPv4 or IPv6 address.
func IsValidIP(s string) bool {
	return net.ParseIP(s) != nil
}

// GetLocalIPv4 returns the local IPv4 address used for outbound traffic.
func GetLocalIPv4() (net.IP, error) {
	conn, err := net.Dial("udp", ipv4RouteProbeAddress)
	if err != nil {
		return nil, fmt.Errorf("determine outbound IPv4 address: %w", err)
	}
	defer func() { _ = conn.Close() }()

	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, errors.New("outbound connection did not report a UDP address")
	}
	return localAddr.IP, nil
}
