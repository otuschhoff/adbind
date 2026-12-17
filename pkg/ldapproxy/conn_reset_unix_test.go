//go:build !windows

package ldapproxy

import (
	"errors"
	"syscall"
)

func isConnectionResetError(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED)
}
