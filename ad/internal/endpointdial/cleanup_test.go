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
	for _, lateCancellation := range []bool{false, true} {
		t.Run(map[bool]string{false: "cleanup", true: "cancellation"}[lateCancellation], func(t *testing.T) {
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
			cause := errors.New("loser cleanup")
			if lateCancellation {
				cause = nil
			}
			conn, err := Dial(ctx, "tcp", []string{"first", "second"}, time.Second, func(work context.Context, _, _ string) (net.Conn, error) {
				if calls.Add(1) == 1 {
					<-entered
					return closingConn{winner, nil, &wonClosed}, nil
				}
				close(entered)
				<-work.Done()
				if lateCancellation {
					cancel()
				}
				return closingConn{loser, cause, &lostClosed}, nil
			})
			want := cause
			if lateCancellation {
				want = context.Canceled
			}
			if conn != nil || !errors.Is(err, want) || wonClosed.Load() != 1 || lostClosed.Load() != 1 {
				t.Fatal("selected connection escaped failed drain", conn, err, wonClosed.Load(), lostClosed.Load())
			}
		})
	}
}
