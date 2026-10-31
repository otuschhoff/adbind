package endpointdial

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type closingConn struct {
	net.Conn
	cause  error
	closed *atomic.Int32
}

func (connection closingConn) Close() error {
	connection.closed.Add(1)
	return errors.Join(connection.Conn.Close(), connection.cause)
}

func TestDialJoinsAndClosesLosingConnections(t *testing.T) {
	var calls, closed atomic.Int32
	entered := make(chan struct{})
	winner, peer := net.Pipe()
	loser, other := net.Pipe()
	defer func() {
		if err := errors.Join(peer.Close(), other.Close()); err != nil {
			t.Error(err)
		}
	}()
	conn, err := Dial(t.Context(), "tcp", []string{"first", "second"}, time.Second, func(ctx context.Context, _, _ string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			<-entered
			return winner, nil
		}
		close(entered)
		<-ctx.Done()
		return closingConn{loser, nil, &closed}, nil
	})
	if err != nil || conn != winner || closed.Load() != 1 {
		t.Fatal(conn, err, closed.Load())
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDialRefusesNilAndPreservesFailures(t *testing.T) {
	cause := errors.New("dial failure")
	for _, dial := range []func(context.Context, string, string) (net.Conn, error){
		func(context.Context, string, string) (net.Conn, error) { return nil, nil },
		func(context.Context, string, string) (net.Conn, error) { return nil, cause },
	} {
		if conn, err := Dial(t.Context(), "tcp", []string{"one"}, time.Second, dial); conn != nil || err == nil {
			t.Fatal("false dial success")
		}
	}
	var missing context.Context
	if _, err := Dial(missing, "tcp", []string{"one"}, time.Second, nil); err == nil {
		t.Fatal("nil context accepted")
	}
	if _, err := Dial(t.Context(), "unix", []string{"one"}, time.Second, nil); err == nil {
		t.Fatal("unsupported network accepted")
	}
	if _, err := Dial(t.Context(), "tcp", nil, time.Second, nil); err == nil {
		t.Fatal("empty addresses accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if conn, err := Dial(ctx, "tcp", []string{"one"}, time.Second, nil); conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(conn, err)
	}
}

func TestLosingCleanupFailureCannotBecomeSuccess(t *testing.T) {
	cause := errors.New("loser cleanup")
	first, second := net.Pipe()
	defer func() {
		if err := second.Close(); err != nil {
			t.Error(err)
		}
	}()
	var closed atomic.Int32
	conn, err := Dial(t.Context(), "tcp", []string{"one"}, time.Second, func(context.Context, string, string) (net.Conn, error) {
		return closingConn{first, cause, &closed}, errors.New("connect failed after allocation")
	})
	if conn != nil || !errors.Is(err, cause) || closed.Load() != 1 {
		t.Fatal(conn, err, closed.Load())
	}
}
