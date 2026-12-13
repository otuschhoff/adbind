//go:build linux

package prompt

import "golang.org/x/sys/unix"

const (
	termiosGetReq uint = unix.TCGETS
	termiosSetReq uint = unix.TCSETSF
)

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	return openUnixTerminal()
}

func flushUnixInput(fd int) error {
	return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
}
