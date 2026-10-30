package dnsclient

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type faultConn struct {
	net.Conn
	deadlineErr error
	closed      atomic.Bool
}

func (conn *faultConn) SetDeadline(time.Time) error    { return conn.deadlineErr }
func (conn *faultConn) Write(body []byte) (int, error) { return len(body) - 1, nil }
func (conn *faultConn) Close() error {
	conn.closed.Store(true)
	return conn.Conn.Close()
}

func TestInjectedTransportErrorsAreExplicitAndClosed(t *testing.T) {
	deadlineErr := errors.New("cannot set deadline")
	for _, test := range []struct {
		name     string
		deadline error
		want     error
	}{
		{"deadline", deadlineErr, deadlineErr},
		{"short-write", nil, io.ErrShortWrite},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, peer := net.Pipe()
			defer func() {
				if err := peer.Close(); err != nil {
					t.Error(err)
				}
			}()
			conn := &faultConn{Conn: client, deadlineErr: test.deadline}
			name, err := dnsmessage.NewName("dc.example.test.")
			if err != nil {
				t.Fatal(err)
			}
			_, err = Exchange(t.Context(), "192.0.2.53", dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
				func(context.Context, string, string) (net.Conn, error) { return conn, nil })
			if !errors.Is(err, test.want) || !conn.closed.Load() {
				t.Fatalf("transport error/close lost: err=%v closed=%v", err, conn.closed.Load())
			}
		})
	}
}
