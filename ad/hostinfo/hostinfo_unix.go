//go:build linux || darwin

package hostinfo

import (
	"fmt"
	"os"
)

const resolvConfPath = "/etc/resolv.conf"

func platformHostname() (string, error) {
	host, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("os.Hostname: %w", err)
	}
	return host, nil
}

func platformDomain() (string, error) {
	f, err := os.Open(resolvConfPath)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", resolvConfPath, err)
	}
	return parseResolvConf(f)
}
