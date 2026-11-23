//go:build !windows

package server

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
)

// SystemdListener returns a listener created from systemd socket activation.
// It returns (listener, true, nil) when activated, otherwise (nil, false, nil).
func SystemdListener() (net.Listener, bool, error) {
	return SystemdListenerWithGuard(nil)
}

// SystemdListenerWithGuard captures inherited descriptors before the guard can
// allocate new FDs, but does not prepare a listener until ownership is acquired.
func SystemdListenerWithGuard(guard func() error) (net.Listener, bool, error) {
	listenPid := os.Getenv("LISTEN_PID")
	listenFds := os.Getenv("LISTEN_FDS")
	if listenPid == "" && listenFds == "" {
		return nil, false, acquireActivationGuard(guard)
	}

	pid, err := strconv.Atoi(listenPid)
	if err != nil || pid < 1 {
		return nil, false, errors.New("invalid systemd LISTEN_PID")
	}
	if pid != os.Getpid() {
		return nil, false, acquireActivationGuard(guard)
	}

	fds, err := strconv.Atoi(listenFds)
	if err != nil || fds != 1 {
		return nil, false, errors.New("systemd activation requires exactly one winbind listener")
	}

	listener, err := adoptSystemdWinbindListener(guard)
	if err != nil {
		return nil, false, err
	}
	return listener, true, nil
}

func adoptSystemdWinbindListener(guard func() error) (net.Listener, error) {
	file := os.NewFile(uintptr(3), "systemd-socket")
	if file == nil {
		return nil, fmt.Errorf("failed to open systemd socket fd")
	}
	if _, statErr := file.Stat(); statErr != nil {
		return nil, errors.Join(statErr, file.Close())
	}
	if acquireActivationGuardErr := acquireActivationGuard(guard); acquireActivationGuardErr != nil {
		return nil, errors.Join(acquireActivationGuardErr, file.Close())
	}
	listener, err := net.FileListener(file)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		if listener != nil {
			closeErr = errors.Join(closeErr, listener.Close())
		}
		return nil, errors.Join(err, closeErr)
	}
	if _, ok := listener.(*net.UnixListener); !ok {
		return nil, errors.Join(errors.New("systemd activation requires a Unix stream socket"), listener.Close())
	}
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if err := os.Unsetenv(name); err != nil {
			return nil, errors.Join(err, listener.Close())
		}
	}
	return listener, nil
}
