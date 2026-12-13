//go:build darwin

package prompt

import (
	"fmt"

	"golang.org/x/sys/unix"
)

const (
	termiosGetReq uint = unix.TIOCGETA
	termiosSetReq uint = unix.TIOCSETAF
)

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	return openUnixTerminal()
}

func flushUnixInput(fd int) error {
	if err := unix.IoctlSetInt(fd, unix.TIOCFLUSH, 1); err != nil { // FREAD = 1
		return fmt.Errorf("flush unix terminal input: %w", err)
	}
	return nil
}
