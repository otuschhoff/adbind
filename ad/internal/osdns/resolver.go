// Package osdns reads bootstrap routing hints, never authoritative AD evidence.
package osdns

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
)

const (
	maxBytes   = 1 << 20
	maxServers = 128
)

var windowsDNSPlaceholders = [...]netip.Addr{
	netip.MustParseAddr("fec0:0:0:ffff::1"),
	netip.MustParseAddr("fec0:0:0:ffff::2"),
	netip.MustParseAddr("fec0:0:0:ffff::3"),
}

func isWindowsDNSPlaceholder(address netip.Addr) bool {
	// Windows may report these deprecated defaults without a usable IPv6 DNS route.
	return slices.Contains(windowsDNSPlaceholders[:], address.WithZone(""))
}

func Parse(reader io.Reader) ([]netip.AddrPort, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBytes {
		return nil, errors.New("OS DNS configuration exceeds 1 MiB")
	}
	var servers []netip.AddrPort
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || fields[0] != "nameserver" {
			continue
		}
		if len(fields) < 2 {
			return nil, errors.New("OS DNS configuration has an empty nameserver")
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, errors.New("OS DNS configuration has an invalid numeric nameserver")
		}
		server := netip.AddrPortFrom(addr.Unmap(), 53)
		if !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
		if len(servers) > maxServers {
			return nil, errors.New("OS DNS configuration exceeds its server limit")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, errors.New("OS DNS configuration has no nameservers")
	}
	return servers, nil
}

func readFile(ctx context.Context, path string) (servers []netip.AddrPort, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("OS DNS configuration: %w", err)
	}
	defer func() {
		err = errors.Join(err, file.Close(), ctx.Err())
		if err != nil {
			servers = nil
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("OS DNS configuration must be a bounded regular file")
	}
	return Parse(file)
}
