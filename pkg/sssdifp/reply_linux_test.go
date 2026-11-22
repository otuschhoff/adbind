//go:build linux

package sssdifp

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/internal/dbustest"
	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestInfoPipeReplyKeepsAdmissionUntilWriteCompletes(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "completed-reply", true: "shutdown-interrupts-writer"}[shutdown], func(t *testing.T) {
			var blocked atomic.Bool
			entered, release := make(chan struct{}), make(chan struct{})
			var unblock sync.Once
			service, client, _, _ := fixture(t, true, func(opts *Options, backend *querytest.Backend) {
				opts.Socket = replyProxy(t, opts.Socket, &blocked, entered, release)
				opts.Limits.MaxWorkers = 1
				backend.Users[0].Gecos = strings.Repeat("x", MaxText)
				backend.Users[0].HomeDirectory = strings.Repeat("x", MaxText)
				backend.Users[0].Shell = strings.Repeat("x", MaxText)
				borrow := opts.Borrow
				opts.Borrow = func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
					blocked.Store(true)
					return borrow(ctx, fn)
				}
			})
			t.Cleanup(func() { unblock.Do(func() { close(release) }) })
			wire, ok := service.wire.(*net.UnixConn)
			if !ok {
				t.Fatal("expected owned Unix bus connection")
			}
			if err := wire.SetWriteBuffer(1024); err != nil {
				t.Fatal(err)
			}
			completed := make(chan error, 1)
			go func() {
				var values map[string]dbus.Variant
				completed <- rpc(t, client, userPath("example.test", 20001), properties+".GetAll", Name+".Users.User").Store(&values)
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("reply did not reach blocked bus writer")
			}
			state := service.Snapshot().Admission
			if state.Workers != 1 || state.ReservedBytes != netutil.InfoPipeRequestBytes {
				t.Fatal("reply serialization/write escaped request admission", state)
			}
			if shutdown {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if err := service.Close(ctx); err != nil {
					t.Fatal("shutdown waited for the blocked writer's longer I/O deadline", err)
				}
				state := service.Snapshot().Admission
				if state.Workers != 0 || state.ReservedBytes != 0 || !state.Stopped {
					t.Fatal("shutdown leaked reply admission", state)
				}
				unblock.Do(func() { close(release) })
				select {
				case err := <-completed:
					if err == nil {
						t.Fatal("interrupted reply became success")
					}
				case <-time.After(time.Second):
					t.Fatal("interrupted client did not finish")
				}
				return
			}
			unblock.Do(func() { close(release) })
			select {
			case err := <-completed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("reply did not complete after releasing bus")
			}
		})
	}
}

func replyProxy(t *testing.T, destination string, blocked *atomic.Bool, entered chan struct{}, release <-chan struct{}) string {
	t.Helper()
	path := filepath.Join(dbustest.SocketDirectory(t), "proxy")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
	})
	ready := make(chan struct{})
	go func() {
		defer close(ready)
		client, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() {
			if closeErr := client.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				t.Error(closeErr)
			}
		}()
		bus, err := net.Dial("unix", destination)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() {
			if err := bus.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		}()
		reverse := make(chan struct{})
		go func() { defer close(reverse); _, _ = io.Copy(client, bus) }()
		defer func() {
			if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
			if err := bus.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
			<-reverse
		}()
		var once sync.Once
		buffer := make([]byte, 4096)
		for {
			n, readErr := client.Read(buffer)
			if n > 0 {
				if blocked.Load() {
					once.Do(func() { close(entered) })
					select {
					case <-release:
					case <-t.Context().Done():
						return
					}
				}
				if _, err := bus.Write(buffer[:n]); err != nil {
					return
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) && !errors.Is(readErr, net.ErrClosed) {
					t.Error(readErr)
				}
				return
			}
		}
	}()
	t.Cleanup(func() {
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Error("private reply proxy did not drain")
		}
	})
	return path
}
