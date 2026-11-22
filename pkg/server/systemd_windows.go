package server

import (
	"errors"
	"net"
)

// SystemdListener reports that systemd socket activation is unavailable on Windows.
func SystemdListener() (net.Listener, bool, error) {
	return nil, false, errors.New("systemd socket activation is unsupported on Windows")
}
