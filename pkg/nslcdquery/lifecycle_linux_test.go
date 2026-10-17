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
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.AcceptUnix()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return server, client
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
			done := make(chan error, 1)
			go func() { defer server.Close(); done <- r.Serve(ctx, server) }()
			if _, err := client.Write(requestBytes(0x80001, text("alice"))); err != nil {
				t.Fatal(err)
			}
			<-entered
			if mode == "peer-close" {
				client.Close()
			} else if mode == "parent-cancel" {
				cancel()
			}
			select {
			case err := <-done:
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
		go func() { defer server.Close(); done <- r.Serve(context.Background(), server) }()
		query := requestBytes(0x80001, text("alice"))
		if pipeline {
			query = append(query, requestBytes(0x80001, text("bob"))...)
		}
		if _, err := client.Write(query); err != nil {
			t.Fatal(err)
		}
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(client)
		if err != nil && (!pipeline || !errors.Is(err, syscall.ECONNRESET)) || len(reply) != 12+len(userRecord()) {
			t.Fatal("half-close dropped reply or processed a second request", len(reply), err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		client.Close()
	}
}
