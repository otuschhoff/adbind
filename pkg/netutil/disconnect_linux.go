package netutil

import (
	"context"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

const disconnectPollMilliseconds = 50

// QueryConnectionContext detects full Unix peer closure even while a worker
// is inside a directory request. It never reads or consumes pipelined bytes.
// POLLRDHUP alone is deliberately ignored: a half-closed writer can still read
// its pending reply. Non-Unix test transports retain lifecycle cancellation.
func QueryConnectionContext(parent context.Context, conn net.Conn) (context.Context, func() error, error) {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return parent, func() error { return nil }, nil
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return nil, nil, fmt.Errorf("query disconnect monitor: %w", err)
	}
	ctx, cancel := context.WithCancelCause(parent)
	done := make(chan struct{})
	var monitorErr error
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			var pollErr error
			var disconnected bool
			err := raw.Control(func(fd uintptr) {
				poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLHUP | unix.POLLERR}}
				_, pollErr = unix.Poll(poll, disconnectPollMilliseconds)
				disconnected = poll[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0
			})
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				monitorErr = fmt.Errorf("query disconnect monitor: %w", err)
				cancel(monitorErr)
				return
			}
			if pollErr == unix.EINTR {
				continue
			}
			if pollErr != nil {
				monitorErr = fmt.Errorf("query disconnect poll: %w", pollErr)
				cancel(monitorErr)
				return
			}
			if disconnected {
				cancel(net.ErrClosed)
				return
			}
		}
	}()
	return ctx, func() error { cancel(context.Canceled); <-done; return monitorErr }, nil
}
