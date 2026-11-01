package nettest

import "syscall"

const (
	connectionReset   = syscall.WSAECONNRESET
	connectionAborted = syscall.WSAECONNABORTED
)
