//go:build windows

package ldapproxy

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isConnectionResetError(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAECONNABORTED)
}
