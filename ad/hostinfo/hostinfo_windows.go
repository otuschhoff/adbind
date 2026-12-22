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
	maxComputerNameAttempts   = 4
)

func platformHostname() (string, error) {
	return getComputerNameEx(windows.ComputerNameDnsFullyQualified)
}

func platformDomain() (string, error) {
	return getComputerNameEx(windows.ComputerNameDnsDomain)
}

func getComputerNameEx(format uint32) (string, error) {
	var stackBuf [initialComputerNameBufLen]uint16
	buf := stackBuf[:]
	size := uint32(initialComputerNameBufLen)
	for range maxComputerNameAttempts {
		if int(size) > len(buf) {
			buf = make([]uint16, size)
		}
		n := size
		err := windows.GetComputerNameEx(format, &buf[0], &n)
		if err == nil {
			return windows.UTF16ToString(buf[:n]), nil
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) {
			return "", fmt.Errorf("GetComputerNameExW(%d): %w", format, err)
		}
		if n <= size || n > maxComputerNameBufLen {
			return "", fmt.Errorf("GetComputerNameExW(%d): required buffer %d out of bounds", format, n)
		}
		size = n
	}
	return "", fmt.Errorf("GetComputerNameExW(%d): exceeded %d buffer resize attempts", format, maxComputerNameAttempts)
}
