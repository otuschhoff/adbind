//go:build !windows

package nettest

import "syscall"

const (
	connectionReset   = syscall.ECONNRESET
	connectionAborted = syscall.ECONNABORTED
)
