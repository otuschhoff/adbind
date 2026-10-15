//go:build !linux

package netutil

import (
	"context"
	"net"
)

// Query protocols are qualified only on Linux. Other builds retain the parent
// lifecycle for compilation and in-memory transport tests.
func QueryConnectionContext(parent context.Context, conn net.Conn) (context.Context, func() error, error) {
	return parent, func() error { return nil }, nil
}
