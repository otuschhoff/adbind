//go:build darwin

package prompt

import "golang.org/x/sys/unix"

const (
	termiosGetReq uint = unix.TIOCGETA
	termiosSetReq uint = unix.TIOCSETAF
)

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	return openUnixTerminal()
}

func flushUnixInput(fd int) error {
	return unix.IoctlSetInt(fd, unix.TIOCFLUSH, 1) // FREAD = 1
}
