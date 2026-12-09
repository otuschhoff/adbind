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
	maxBytes       = 1 << 20
	maxServers     = 128
	defaultDNSPort = 53
)

func isWindowsDNSPlaceholder(address netip.Addr) bool {
	// Windows may report these deprecated defaults without a usable IPv6 DNS route.
	if !address.Is6() {
		return false
	}
	raw := address.As16()
	return raw == [16]byte{0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 1} ||
		raw == [16]byte{0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 2} ||
		raw == [16]byte{0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 3}
}

// Parse reads bounded resolv.conf data and returns distinct numeric servers in file order.
func Parse(reader io.Reader) ([]netip.AddrPort, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the reader's original error.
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
		server, parseErr := parseNameserver(fields[1:])
		if parseErr != nil {
			return nil, parseErr
		}
		if !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
		if len(servers) > maxServers {
			return nil, errors.New("OS DNS configuration exceeds its server limit")
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return nil, scanErr //nolint:wrapcheck // Preserve the scanner's original error.
	}
	if len(servers) == 0 {
		return nil, errors.New("OS DNS configuration has no nameservers")
	}
	return servers, nil
}

func parseNameserver(fields []string) (netip.AddrPort, error) {
	if len(fields) == 0 {
		return netip.AddrPort{}, errors.New("OS DNS configuration has an empty nameserver")
	}
	addr, err := netip.ParseAddr(fields[0])
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.AddrPort{}, errors.New("OS DNS configuration has an invalid numeric nameserver")
	}
	return netip.AddrPortFrom(addr.Unmap(), defaultDNSPort), nil
}

func readFile(ctx context.Context, path string) ([]netip.AddrPort, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original cancellation error before opening the file.
	}
	file, err := os.Open(path) // #nosec G304 -- Production reads the fixed system resolver path.
	if err != nil {
		return nil, fmt.Errorf("OS DNS configuration: %w", err)
	}
	servers, readErr := parseResolverFile(file)
	if err := errors.Join(readErr, file.Close(), ctx.Err()); err != nil {
		return nil, err
	}
	return servers, nil
}

func parseResolverFile(file *os.File) ([]netip.AddrPort, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("OS DNS configuration must be a bounded regular file")
	}
	return Parse(file)
}
