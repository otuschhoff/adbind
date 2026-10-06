package netutil

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

func CloseOnCancel(ctx context.Context, closer io.Closer) func() bool {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); closer.Close() })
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

type WriteDeadlineConn struct {
	net.Conn
	Timeout time.Duration
	mu      sync.Mutex
}

func (conn *WriteDeadlineConn) Write(payload []byte) (int, error) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if err := conn.Conn.SetWriteDeadline(time.Now().Add(conn.Timeout)); err != nil {
		return 0, err
	}
	return conn.Conn.Write(payload)
}
