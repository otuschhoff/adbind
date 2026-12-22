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
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return "", fmt.Errorf("stat %s: %w", resolvConfPath, statErr)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return "", fmt.Errorf("%s must be a regular file", resolvConfPath)
	}
	return parseResolvConf(f)
}
