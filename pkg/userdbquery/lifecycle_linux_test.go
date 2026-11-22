//go:build linux

package userdbquery

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLifecycleFixture(t, listener)
	client, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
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

func TestUserDBUnixDisconnectHalfCloseAndRequestDeadline(t *testing.T) {
	for _, scenario := range []string{"disconnect", "half-close", "deadline", "idle", "parent"} {
		t.Run(scenario, func(t *testing.T) {
			r, _ := fixture(t, false)
			server, client := unixPair(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entered := make(chan struct{})
			release := make(chan struct{})
			base := r.borrow
			r.borrow = func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
				close(entered)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-release:
					return base(ctx, read)
				}
			}
			r.limits.IOTimeout = time.Second
			r.limits.RequestTimeout = 100 * time.Millisecond
			if scenario == "idle" {
				r.limits.IOTimeout = 30 * time.Millisecond
			}
			done := make(chan lifecycleResult, 1)
			go func() { done <- lifecycleResult{serveErr: r.Serve(ctx, server), closeErr: server.Close()} }()
			if scenario != "idle" {
				if _, err := client.Write([]byte(`{"method":"io.systemd.UserDatabase.GetUserRecord","parameters":{` + serviceParameter + `,"uid":20001}}` + "\x00")); err != nil {
					t.Fatal(err)
				}
				select {
				case <-entered:
				case <-time.After(time.Second):
					t.Fatal("request did not enter provider")
				}
			}
			switch scenario {
			case "disconnect":
				if closeErr := client.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			case "parent":
				cancel()
			case "half-close":
				if err := client.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				close(release)
				reply, err := bufio.NewReader(client).ReadBytes(0)
				if err != nil || !bytes.Contains(reply, []byte("alice@example.test")) {
					t.Fatal("half-close canceled pending reply", string(reply), err)
				}
			}
			select {
			case result := <-done:
				if result.closeErr != nil && !errors.Is(result.closeErr, net.ErrClosed) {
					t.Error("close server connection:", result.closeErr)
				}
				err := result.serveErr
				switch scenario {
				case "half-close":
					if err != nil {
						t.Fatal(err)
					}
				case "deadline":
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal("provider deadline lost", err)
					}
				case "disconnect", "parent":
					if !errors.Is(err, context.Canceled) {
						t.Fatal("provider cancellation lost", err)
					}
				case "idle":
					var timeout net.Error
					if !errors.As(err, &timeout) || !timeout.Timeout() {
						t.Fatal("framing idle deadline lost", err)
					}
				}
			case <-time.After(time.Second):
				t.Fatal("request/monitor did not drain")
			}
		})
	}
}

func TestUserDBRequestDeadlineIncludesBlockedWrite(t *testing.T) {
	r, _ := fixture(t, false)
	r.limits.RequestTimeout = 30 * time.Millisecond
	r.limits.IOTimeout = time.Second
	server, client := net.Pipe()
	defer closeLifecycleFixture(t, client)
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan lifecycleResult, 1)
	go func() { done <- lifecycleResult{serveErr: r.Serve(t.Context(), server), closeErr: server.Close()} }()
	if _, err := client.Write([]byte(`{"method":"io.systemd.UserDatabase.GetUserRecord","parameters":{` + serviceParameter + `,"uid":20001}}` + "\x00")); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-done:
		if result.closeErr != nil && !errors.Is(result.closeErr, net.ErrClosed) {
			t.Error("close server connection:", result.closeErr)
		}
		err := result.serveErr
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("write escaped request deadline", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked write retained request ownership")
	}
}
