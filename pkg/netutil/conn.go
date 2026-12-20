package netutil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// CloseOnCancel schedules closer.Close on context cancellation and ignores its error.
// The returned function reports whether it prevented the close; otherwise it waits
// for the close to finish. A successful stop leaves closing to the caller.
func CloseOnCancel(ctx context.Context, closer io.Closer) func() bool {
	if ctx == nil || closer == nil {
		return func() bool { return true }
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		defer func() { _ = recover() }()
		_ = closer.Close()
	})
	var once sync.Once
	var stopped bool
	return func() bool {
		once.Do(func() {
			stopped = stop()
			if !stopped {
				<-done
			}
		})
		return stopped
	}
}

// WriteDeadlineConn serializes writes and sets a fresh write deadline before
// each one. It leaves the deadline in place on the underlying connection.
type WriteDeadlineConn struct {
	net.Conn
	Timeout time.Duration
	mu      sync.Mutex
}

func (conn *WriteDeadlineConn) Write(payload []byte) (int, error) {
	if conn == nil || conn.Conn == nil {
		return 0, errors.New("write deadline connection is nil")
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.Timeout > 0 {
		if err := conn.SetWriteDeadline(time.Now().Add(conn.Timeout)); err != nil {
			return 0, fmt.Errorf("set connection write deadline: %w", err)
		}
	}
	n, err := conn.Conn.Write(payload)
	if err != nil {
		return n, fmt.Errorf("write connection payload: %w", err)
	}
	return n, nil
}
