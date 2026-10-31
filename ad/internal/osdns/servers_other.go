//go:build !windows

package osdns

import (
	"context"
	"net/netip"
)

func Servers(ctx context.Context) ([]netip.AddrPort, error) {
	return readFile(ctx, "/etc/resolv.conf")
}
