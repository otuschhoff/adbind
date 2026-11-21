//go:build !windows

package osdns

import (
	"context"
	"net/netip"
)

// Servers reads the system resolver file for numeric DNS bootstrap hints.
func Servers(ctx context.Context) ([]netip.AddrPort, error) {
	return readFile(ctx, "/etc/resolv.conf")
}
