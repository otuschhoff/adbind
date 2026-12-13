//go:build linux

package prompt

import (
	"fmt"

	"golang.org/x/sys/unix"
)

const (
	termiosGetReq uint = unix.TCGETS
	termiosSetReq uint = unix.TCSETSF
)

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	return openUnixTerminal()
}

func flushUnixInput(fd int) error {
	if err := unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH); err != nil {
		return fmt.Errorf("flush unix terminal input: %w", err)
	}
	return nil
}
