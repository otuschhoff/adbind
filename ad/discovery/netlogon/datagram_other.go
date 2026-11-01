//go:build !windows

package netlogon

import "syscall"

const datagramTooLarge = syscall.EMSGSIZE
