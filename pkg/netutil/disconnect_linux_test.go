package netutil

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func closeDisconnectFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

func TestQueryConnectionDetectsFullCloseButPreservesHalfClose(t *testing.T) {
	for _, half := range []bool{false, true} {
		t.Run(map[bool]string{false: "full", true: "half"}[half], func(t *testing.T) {
			address := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "pipe"), Net: "unix"}
			listener, err := net.ListenUnix("unix", address)
			if err != nil {
				t.Fatal(err)
			}

			defer closeDisconnectFixture(t, listener)
			client, err := net.DialUnix("unix", nil, address)
			if err != nil {
				t.Fatal(err)
			}
			defer closeDisconnectFixture(t, client)
			server, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer closeDisconnectFixture(t, server)
			ctx, stop, err := QueryConnectionContext(t.Context(), server)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := stop(); err != nil {
					t.Error(err)
				}
			}()
			if half {
				checkHalfClosedReply(ctx, t, client, server)
			}
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				if !errors.Is(context.Cause(ctx), net.ErrClosed) {
					t.Fatal(context.Cause(ctx))
				}
			case <-time.After(time.Second):
				t.Fatal("full peer close did not cancel directory work")
			}
		})
	}
}

func checkHalfClosedReply(ctx context.Context, t *testing.T, client, server *net.UnixConn) {
	t.Helper()
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Fatal("half close discarded pending response")
	case <-time.After(2 * disconnectPollMilliseconds * time.Millisecond):
	}
	written := make(chan error, 1)
	go func() { _, err := server.Write([]byte{42}); written <- err }()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var reply [1]byte
	if _, err := client.Read(reply[:]); err != nil || reply[0] != 42 {
		t.Fatal(reply, err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

func TestQueryConnectionStopDoesNotWaitForPoll(t *testing.T) {
	address := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "pipe"), Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDisconnectFixture(t, listener)
	var elapsed time.Duration
	for range 20 {
		client, err := net.DialUnix("unix", nil, address)
		if err != nil {
			t.Fatal(err)
		}
		server, err := listener.AcceptUnix()
		if err != nil {
			closeDisconnectFixture(t, client)
			t.Fatal(err)
		}
		parent, cancel := context.WithCancel(t.Context())
		ctx, stop, err := QueryConnectionContext(parent, server)
		if err != nil {
			closeDisconnectFixture(t, client)
			closeDisconnectFixture(t, server)
			cancel()
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		start := time.Now()
		cancel()
		if err := stop(); err != nil {
			t.Error(err)
		}
		elapsed += time.Since(start)
		if err := stop(); err != nil || ctx.Err() != context.Canceled {
			t.Error("monitor stop was not idempotent", err, ctx.Err())
		}
		closeDisconnectFixture(t, client)
		closeDisconnectFixture(t, server)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("twenty canceled monitors retained their polling delay: %s", elapsed)
	}
}
