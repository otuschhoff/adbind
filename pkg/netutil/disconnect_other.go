//go:build !linux

package netutil

import (
	"context"
	"errors"
	"net"
)

// QueryConnectionContext returns parent and a no-op cleanup on non-Linux
// builds. It does not monitor the connection for peer closure.
func QueryConnectionContext(parent context.Context, _ net.Conn) (context.Context, func() error, error) {
	if parent == nil {
		return nil, nil, errors.New("query disconnect monitor requires parent context")
	}
	return parent, func() error { return nil }, nil
}
