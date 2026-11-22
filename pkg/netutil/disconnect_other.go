//go:build !linux

package netutil

import (
	"context"
	"net"
)

// QueryConnectionContext returns parent and a no-op cleanup on non-Linux
// builds. It does not monitor the connection for peer closure.
func QueryConnectionContext(parent context.Context, conn net.Conn) (context.Context, func() error, error) {
	return parent, func() error { return nil }, nil
}
