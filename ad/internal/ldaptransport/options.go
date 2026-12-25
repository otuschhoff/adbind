package ldaptransport

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
)

// Options supplies application-owned transport policy without introducing
// discovery, logging, or daemon dependencies into the protected transport.
type Options struct {
	DefaultDialer Dialer
	CheckRemote   func(net.Conn) error
	WrapWrite     func(net.Conn) net.Conn
	// ProxyFrames bounds decrypted BER before the LDAP dependency can allocate.
	ProxyFrames      bool
	Hooks            observe.Hooks
	OperationTimeout time.Duration
	MaxFrameBytes    int
	MaxBERNodes      int
	FrameError       func(error)
	Mutation         *MutationTracker
}

type optionsKey struct{}

// WithOptions returns an operation context carrying transport adapters. Options
// are scoped to this operation, never installed as process-wide defaults.
func WithOptions(ctx context.Context, options Options) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, optionsKey{}, options)
}

type writeDeadlineConn struct {
	net.Conn
	mu      sync.Mutex
	timeout time.Duration
}

func (c *writeDeadlineConn) Write(body []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	timeout := c.timeout
	if timeout == 0 {
		timeout = defaultDialTimeout
	}
	if err := c.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return 0, err //nolint:wrapcheck // Preserve the connection's deadline error verbatim.
	}
	return c.Conn.Write(body) //nolint:wrapcheck // Preserve the connection's write error verbatim.
}
