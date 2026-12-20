package netutil

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const disconnectPollMilliseconds = 50

// QueryConnectionContext detects full Unix peer closure even while a worker
// is inside a directory request. It never reads or consumes pipelined bytes.
// POLLRDHUP alone is deliberately ignored: a half-closed writer can still read
// its pending reply. Non-Unix test transports retain lifecycle cancellation.
func QueryConnectionContext(parent context.Context, conn net.Conn) (context.Context, func() error, error) {
	if parent == nil {
		return nil, nil, errors.New("query disconnect monitor requires parent context")
	}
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
		defer func() {
			if recovered := recover(); recovered != nil {
				err := fmt.Errorf("query disconnect monitor panicked: %v", recovered)
				monitorErr = err
				cancel(err)
			}
		}()
		monitorQueryDisconnect(ctx, raw, wakeupFD, func(cause, stopErr error) {
			monitorErr = stopErr
			cancel(cause)
		})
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

func monitorQueryDisconnect(ctx context.Context, raw syscall.RawConn, wakeupFD int32, stop func(cause, stopErr error)) {
	for ctx.Err() == nil {
		poll := pollQueryDisconnect(raw, wakeupFD)
		switch {
		case poll.controlErr != nil && ctx.Err() != nil:
			return
		case poll.controlErr != nil:
			err := fmt.Errorf("query disconnect monitor: %w", poll.controlErr)
			stop(err, err)
			return
		case errors.Is(poll.pollErr, unix.EINTR):
			continue
		case poll.pollErr != nil:
			err := fmt.Errorf("query disconnect poll: %w", poll.pollErr)
			stop(err, err)
			return
		case poll.disconnected:
			stop(net.ErrClosed, nil)
			return
		}
	}
}

type queryDisconnectPoll struct {
	disconnected bool
	pollErr      error
	controlErr   error
}

func pollQueryDisconnect(raw syscall.RawConn, wakeupFD int32) queryDisconnectPoll {
	var result queryDisconnectPoll
	result.controlErr = raw.Control(func(fd uintptr) {
		if fd > math.MaxInt32 {
			result.pollErr = errors.New("query socket descriptor is out of poll range")
			return
		}
		poll := [2]unix.PollFd{
			{Fd: int32(fd), Events: unix.POLLHUP | unix.POLLERR},
			{Fd: wakeupFD, Events: unix.POLLIN},
		}
		_, result.pollErr = unix.Poll(poll[:], disconnectPollMilliseconds)
		result.disconnected = poll[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0
	})
	return result
}
