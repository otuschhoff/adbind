//go:build windows

package hostinfo

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

const (
	initialComputerNameBufLen = 256
	maxComputerNameBufLen     = 4096
)

func platformHostname() (string, error) {
	return getComputerNameEx(windows.ComputerNameDnsFullyQualified)
}

func platformDomain() (string, error) {
	return getComputerNameEx(windows.ComputerNameDnsDomain)
}

func getComputerNameEx(format uint32) (string, error) {
	size := uint32(initialComputerNameBufLen)
	for {
		buf := make([]uint16, size)
		n := size
		err := windows.GetComputerNameEx(format, &buf[0], &n)
		if err == nil {
			return windows.UTF16ToString(buf[:n]), nil
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) {
			return "", fmt.Errorf("GetComputerNameExW(%d): %w", format, err)
		}
		if n == 0 || n > maxComputerNameBufLen {
			return "", fmt.Errorf("GetComputerNameExW(%d): required buffer %d exceeds limit", format, n)
		}
		size = n
	}
}
