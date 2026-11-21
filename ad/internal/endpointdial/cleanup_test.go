package endpointdial

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestSelectedConnectionCannotHideLateCancellationOrCleanup(t *testing.T) {
	for _, test := range []struct {
		name         string
		cancelParent bool
		failClose    bool
	}{
		{name: "cleanup", failClose: true},
		{name: "cancellation", cancelParent: true},
		{name: "cancellation and cleanup", cancelParent: true, failClose: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			winner, peer := net.Pipe()
			loser, other := net.Pipe()
			defer func() {
				if err := errors.Join(peer.Close(), other.Close()); err != nil {
					t.Error(err)
				}
			}()
			var calls, wonClosed, lostClosed atomic.Int32
			entered := make(chan struct{})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var cause error
			if test.failClose {
				cause = errors.New("loser cleanup")
			}
			conn, err := Dial(ctx, "tcp", []string{"first", "second"}, time.Second, func(work context.Context, _, _ string) (net.Conn, error) {
				if calls.Add(1) == 1 {
					<-entered
					return closingConn{winner, nil, &wonClosed}, nil
				}
				close(entered)
				<-work.Done()
				if test.cancelParent {
					cancel()
				}
				return closingConn{loser, cause, &lostClosed}, nil
			})
			if conn != nil || err == nil || wonClosed.Load() != 1 || lostClosed.Load() != 1 {
				t.Fatal("selected connection escaped failed drain", conn, err, wonClosed.Load(), lostClosed.Load())
			}
			if test.cancelParent && !errors.Is(err, context.Canceled) {
				t.Fatal("lost parent cancellation", err)
			}
			if test.failClose && !errors.Is(err, cause) {
				t.Fatal("lost cleanup error", err)
			}
		})
	}
}
