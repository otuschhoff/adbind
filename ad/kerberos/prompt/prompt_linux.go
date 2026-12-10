//go:build linux

package prompt

import (
	"errors"

	"golang.org/x/sys/unix"
)

const (
	termiosGetReq uint = unix.TCGETS
	termiosSetReq uint = unix.TCSETS
)

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrNoTerminal
	}
	foreground, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil || foreground != unix.Getpgrp() {
		return nil, errors.Join(ErrNoTerminal, unix.Close(fd))
	}
	if _, err := unix.IoctlGetTermios(fd, termiosGetReq); err != nil {
		return nil, errors.Join(ErrNoTerminal, unix.Close(fd))
	}
	return &unixTerminal{fd: fd}, nil
}
