//go:build !windows

package server

import (
	"fmt"
	"net"
	"os"
	"strconv"
)

// SystemdListener returns a listener created from systemd socket activation.
// It returns (listener, true, nil) when activated, otherwise (nil, false, nil).
func SystemdListener() (net.Listener, bool, error) {
	listenPid := os.Getenv("LISTEN_PID")
	listenFds := os.Getenv("LISTEN_FDS")
	if listenPid == "" || listenFds == "" {
		return nil, false, nil
	}

	pid, err := strconv.Atoi(listenPid)
	if err != nil || pid != os.Getpid() {
		return nil, false, nil
	}

	fds, err := strconv.Atoi(listenFds)
	if err != nil || fds < 1 {
		return nil, false, nil
	}

	file := os.NewFile(uintptr(3), "systemd-socket")
	if file == nil {
		return nil, false, fmt.Errorf("failed to open systemd socket fd")
	}
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, false, err
	}

	return listener, true, nil
}
