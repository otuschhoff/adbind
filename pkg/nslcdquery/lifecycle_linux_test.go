//go:build linux

package nslcdquery

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nslcd")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLifecycleFixture(t, listener)
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.AcceptUnix()
	if err != nil {
		closeLifecycleFixture(t, client)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closeLifecycleFixture(t, client)
		closeLifecycleFixture(t, server)
	})
	return server, client
}

func closeLifecycleFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

type lifecycleResult struct {
	serveErr error
	closeErr error
}

func TestNSLCDPeerCloseAndLifecycleCancelBlockedProvider(t *testing.T) {
	for _, mode := range []string{"peer-close", "parent-cancel", "request-deadline"} {
		t.Run(mode, func(t *testing.T) {
			entered := make(chan struct{})
			timeout := 5 * time.Second
			if mode == "request-deadline" {
				timeout = 80 * time.Millisecond
			}
			r, err := New("debian12-amd64", func(ctx context.Context, _ func(context.Context, *identityquery.Service) error) error {
				close(entered)
				<-ctx.Done()
				return ctx.Err()
			}, netutil.Limits{RequestTimeout: timeout})
			if err != nil {
				t.Fatal(err)
			}
			server, client := unixPair(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan lifecycleResult, 1)
			go func() { done <- lifecycleResult{serveErr: r.Serve(ctx, server), closeErr: server.Close()} }()
			if _, err := client.Write(requestBytes(0x80001, text(t, "alice"))); err != nil {
				t.Fatal(err)
			}
			<-entered
			switch mode {
			case "peer-close":
				if closeErr := client.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			case "parent-cancel":
				cancel()
			}
			select {
			case result := <-done:
				if result.closeErr != nil && !errors.Is(result.closeErr, net.ErrClosed) {
					t.Error("close server connection:", result.closeErr)
				}
				err := result.serveErr
				if mode == "request-deadline" && !errors.Is(err, context.DeadlineExceeded) ||
					mode != "request-deadline" && !errors.Is(err, context.Canceled) {
					t.Fatal("blocked generation did not observe cancellation", err)
				}
			case <-time.After(time.Second):
				t.Fatal("blocked generation retained connection")
			}
		})
	}
}

func TestNSLCDHalfClosePreservesReplyAndPipeliningDoesNotRepeat(t *testing.T) {
	r, _ := fixture(t, Options{})
	for _, pipeline := range []bool{false, true} {
		server, client := unixPair(t)
		done := make(chan error, 1)
		go func() { done <- errors.Join(r.Serve(context.Background(), server), server.Close()) }()
		query := requestBytes(0x80001, text(t, "alice"))
		if pipeline {
			query = append(query, requestBytes(0x80001, text(t, "bob"))...)
		}
		if _, err := client.Write(query); err != nil {
			t.Fatal(err)
		}
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(client)
		if err != nil && (!pipeline || !errors.Is(err, syscall.ECONNRESET)) || len(reply) != 12+len(userRecord(t)) {
			t.Fatal("half-close dropped reply or processed a second request", len(reply), err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if closeErr := client.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}
}
