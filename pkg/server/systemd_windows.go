package server

import (
	"errors"
	"net"
)

func SystemdListener() (net.Listener, bool, error) {
	return nil, false, errors.New("systemd socket activation is unsupported on Windows")
}
