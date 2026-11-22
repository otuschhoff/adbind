package netutil

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"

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
	wakeup, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		return nil, nil, fmt.Errorf("query disconnect wakeup: %w", err)
	}
	if wakeup < 0 || wakeup > math.MaxInt32 {
		return nil, nil, errors.Join(errors.New("query disconnect wakeup descriptor is out of poll range"), unix.Close(wakeup))
	}
	wakeupFD := int32(wakeup)
	ctx, cancel := context.WithCancelCause(parent)
	done := make(chan struct{})
	wakeDone := make(chan struct{})
	var wakeErr error
	context.AfterFunc(ctx, func() {
		defer close(wakeDone)
		var value [8]byte
		binary.NativeEndian.PutUint64(value[:], 1)
		for {
			_, wakeErr = unix.Write(wakeup, value[:])
			if wakeErr != unix.EINTR {
				break
			}
		}
	})
	var monitorErr error
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			var pollErr error
			var disconnected bool
			err := raw.Control(func(fd uintptr) {
				if fd > math.MaxInt32 {
					pollErr = errors.New("query socket descriptor is out of poll range")
					return
				}
				poll := []unix.PollFd{
					{Fd: int32(fd), Events: unix.POLLHUP | unix.POLLERR},
					{Fd: wakeupFD, Events: unix.POLLIN},
				}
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
			if errors.Is(pollErr, unix.EINTR) {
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
	var stopOnce sync.Once
	var stopErr error
	return ctx, func() error {
		stopOnce.Do(func() {
			cancel(context.Canceled)
			<-done
			<-wakeDone
			stopErr = errors.Join(monitorErr, wakeErr, unix.Close(wakeup))
		})
		return stopErr
	}, nil
}
