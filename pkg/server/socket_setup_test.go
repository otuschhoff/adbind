//go:build !windows

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

type setupTestListener struct {
	closeErr error
	closed   int
}

type setupFileInfo struct{ uid uint32 }

func (setupFileInfo) Name() string       { return "fixture" }
func (setupFileInfo) Size() int64        { return 0 }
func (setupFileInfo) Mode() os.FileMode  { return os.ModeDir | 0o755 }
func (setupFileInfo) ModTime() time.Time { return time.Time{} }
func (setupFileInfo) IsDir() bool        { return true }
func (info setupFileInfo) Sys() any      { return &syscall.Stat_t{Uid: info.uid} }

func fakeSocketSetup(t *testing.T, limits netutil.Limits) (*Server, *setupTestListener, map[string]bool) {
	t.Helper()
	s, err := NewServerWithLimits(nil, "/fixture/winbind", &mockHandler{}, limits, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener := &setupTestListener{}
	files := map[string]bool{"/fixture": true}
	s.ops = &socketOperations{
		euid: func() int { return 1001 }, uid: func() int { return 1001 },
		stat: func(path string) (os.FileInfo, error) {
			if files[path] {
				return setupFileInfo{}, nil
			}
			return nil, os.ErrNotExist
		},
		mkdirAll: func(path string, _ os.FileMode) error { files[path] = true; return nil },
		chmod:    func(string, os.FileMode) error { return nil },
		chown:    func(string, int, int) error { return nil },
		remove: func(path string) error {
			if !files[path] {
				return os.ErrNotExist
			}
			delete(files, path)
			return nil
		},
		listen: func(string, string) (net.Listener, error) {
			files[s.socketPath] = true
			return listener, nil
		},
		command: func(context.Context, ...string) ([]byte, error) { return nil, nil },
	}
	return s, listener, files
}

func awaitSocketSetup(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("socket setup/shutdown did not complete")
		return nil
	}
}

func TestSocketSetupRestorationFailureCannotSucceed(t *testing.T) {
	s, listener, files := fakeSocketSetup(t, netutil.Limits{})
	cause := errors.New("synthetic restoration failure")
	restores := 0
	s.ops.command = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "chown" && args[1] == "0:0" && args[2] == "/fixture" {
			restores++
			if restores == 1 {
				return nil, cause
			}
		}
		return nil, nil
	}
	bound, err := s.prepareListener()
	if bound != nil || !errors.Is(err, cause) || listener.closed != 1 || files[s.socketPath] {
		t.Fatalf("restoration failure appeared successful or leaked socket: %v %v closed=%d files=%v", bound, err, listener.closed, files)
	}
	if err := s.Stop(); err != nil || s.restoreDir != "" || restores != 2 {
		t.Fatalf("stop did not retry outstanding restoration: %v %q restores=%d", err, s.restoreDir, restores)
	}
	if _, err := s.prepareListener(); !errors.Is(err, context.Canceled) {
		t.Fatalf("failed setup was reused as a healthy listener: %v", err)
	}
}

func TestSocketSetupStopCancelsCommandButNotRestoration(t *testing.T) {
	s, listener, _ := fakeSocketSetup(t, netutil.Limits{RequestTimeout: time.Minute, ShutdownTimeout: time.Second})
	entered := make(chan struct{})
	restored := false
	s.ops.command = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[1] == "1001:0" {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if ctx.Err() != nil {
			return nil, errors.New("restoration inherited cancelled setup context")
		}
		if _, ok := ctx.Deadline(); !ok {
			return nil, errors.New("restoration has no independent deadline")
		}
		restored = true
		return nil, nil
	}
	startDone, stopDone := make(chan error, 1), make(chan error, 1)
	go func() { _, err := s.prepareListener(); startDone <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("fixture command not entered")
	}
	go func() { stopDone <- s.Stop() }()
	if err := awaitSocketSetup(t, startDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("setup lost cancellation: %v", err)
	}
	if err := awaitSocketSetup(t, stopDone); err != nil || !restored || listener.closed != 0 {
		t.Fatalf("stop/restoration failed: %v restored=%t close=%d", err, restored, listener.closed)
	}
}

func TestSocketSetupCommandAndRestoreDeadlines(t *testing.T) {
	for _, stallRestore := range []bool{false, true} {
		t.Run(fmt.Sprint(stallRestore), func(t *testing.T) {
			requestTimeout := 25 * time.Millisecond
			if stallRestore {
				requestTimeout = time.Minute
			}
			s, listener, files := fakeSocketSetup(t, netutil.Limits{RequestTimeout: requestTimeout, ShutdownTimeout: 25 * time.Millisecond})
			s.ops.command = func(ctx context.Context, args ...string) ([]byte, error) {
				restore := args[1] == "0:0" && args[2] == "/fixture"
				if restore == stallRestore {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return nil, nil
			}
			done := make(chan error, 1)
			go func() { _, err := s.prepareListener(); done <- err }()
			if err := awaitSocketSetup(t, done); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("command stall lost deadline: %v", err)
			}
			if files[s.socketPath] || (stallRestore && listener.closed != 1) {
				t.Fatal("deadline left an owned listener/socket behind")
			}
			s.ops.command = func(context.Context, ...string) ([]byte, error) { return nil, nil }
			if err := s.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSocketSetupRollbackRetainsAllCauses(t *testing.T) {
	s, listener, _ := fakeSocketSetup(t, netutil.Limits{})
	setupErr, closeErr, removeErr := errors.New("chmod failed"), errors.New("close failed"), errors.New("remove failed")
	listener.closeErr = closeErr
	s.ops.chmod = func(string, os.FileMode) error { return setupErr }
	s.ops.remove = func(string) error { return removeErr }
	bound, err := s.prepareListener()
	if bound != nil || !errors.Is(err, setupErr) || !errors.Is(err, closeErr) || !errors.Is(err, removeErr) {
		t.Fatalf("rollback discarded a cause: %v %v", bound, err)
	}
	listener.closeErr = nil
	s.ops.remove = func(string) error { return os.ErrNotExist }
	if err := s.Stop(); err != nil {
		t.Fatalf("stop could not retry failed owned cleanup: %v", err)
	}
}

func TestSocketDirectoryPartialCreationRollsBack(t *testing.T) {
	for _, stage := range []string{"mkdir", "chmod", "chown"} {
		t.Run(stage, func(t *testing.T) {
			s, listener, files := fakeSocketSetup(t, netutil.Limits{})
			delete(files, "/fixture")
			cause := errors.New("partial directory setup failed")
			s.ops.command = func(_ context.Context, args ...string) ([]byte, error) {
				if args[0] == "mkdir" {
					files["/fixture"] = true
				}

				if args[0] == stage {
					return nil, cause
				}
				return nil, nil
			}
			if bound, err := s.prepareListener(); bound != nil || !errors.Is(err, cause) || len(files) != 0 || listener.closed != 0 {
				t.Fatalf("partial creation escaped rollback: %v %v files=%v", bound, err, files)
			}
			if err := s.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSocketRootDirectoryFailuresPreserveCauses(t *testing.T) {
	for _, stage := range []string{"stat", "mkdir", "chown", "chmod"} {
		t.Run(stage, func(t *testing.T) {
			s, listener, files := fakeSocketSetup(t, netutil.Limits{})
			cause := errors.New("synthetic root directory failure")
			s.ops.euid = func() int { return 0 }
			s.ops.command = func(context.Context, ...string) ([]byte, error) {
				t.Fatal("root setup unexpectedly invoked sudo")
				return nil, nil
			}
			switch stage {
			case "stat":
				s.ops.stat = func(string) (os.FileInfo, error) { return nil, cause }
			case "mkdir":
				delete(files, "/fixture")
				s.ops.mkdirAll = func(path string, _ os.FileMode) error { files[path] = true; return cause }
			case "chown", "chmod":
				stat := s.ops.stat
				s.ops.stat = func(path string) (os.FileInfo, error) {
					if path == "/fixture" {
						return setupFileInfo{uid: 1001}, nil
					}
					return stat(path)
				}
				if stage == "chown" {
					s.ops.chown = func(string, int, int) error { return cause }
				} else {
					s.ops.chmod = func(string, os.FileMode) error { return cause }
				}
			}
			if bound, err := s.prepareListener(); bound != nil || !errors.Is(err, cause) || listener.closed != 0 {
				t.Fatalf("root setup failure: %v %v", bound, err)
			}
			if stage == "mkdir" && files["/fixture"] {
				t.Fatal("partial root mkdir not rolled back")
			}
			if err := s.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSocketRemovalFallbackIsBoundedAndNonrecursive(t *testing.T) {
	for _, directory := range []bool{false, true} {
		for _, stall := range []bool{false, true} {
			t.Run(fmt.Sprintf("directory=%t/stall=%t", directory, stall), func(t *testing.T) {
				s, _, files := fakeSocketSetup(t, netutil.Limits{})
				path := "/fixture"
				if !directory {
					path = s.socketPath
					files[path] = true
				}
				s.ops.remove = func(string) error { return os.ErrPermission }
				s.ops.command = func(ctx context.Context, args ...string) ([]byte, error) {
					want := []string{"rm", "-f", path}
					if directory {
						want = []string{"rmdir", path}
					}
					if strings.Join(args, "|") != strings.Join(want, "|") {
						t.Fatalf("unsafe cleanup command: %v", args)
					}
					if stall {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					delete(files, path)
					return nil, nil
				}
				ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
				defer cancel()
				err := s.removeSocketPath(ctx, path, directory)
				if stall {
					if !errors.Is(err, os.ErrPermission) || !errors.Is(err, context.DeadlineExceeded) || !files[path] {
						t.Fatalf("cleanup lost causes/state: %v", err)
					}
				} else if err != nil || files[path] {
					t.Fatalf("bounded fallback failed: %v", err)
				}
				if err := s.Stop(); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestSocketProbeCancellationInterruptsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeSocketFixture(t, listener)
	if setDeadlineErr := listener.SetDeadline(time.Now().Add(5 * time.Second)); setDeadlineErr != nil {
		t.Fatal(setDeadlineErr)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- probeWinbinddNull(ctx, nil, path) }()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer closeSocketFixture(t, conn)
	if setProbeDeadlineErr := conn.SetDeadline(time.Now().Add(5 * time.Second)); setProbeDeadlineErr != nil {
		t.Fatal(setProbeDeadlineErr)
	}
	request, err := buildNullRequest(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, len(request))); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := awaitSocketSetup(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("probe hid cancellation: %v", err)
	}
	if _, err := findSocketHolders(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("process scan ignored cancellation: %v", err)
	}
	if _, err := processHasSocket(ctx, 0, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("descriptor scan ignored cancellation: %v", err)
	}
}

func TestSocketSetupSuccessAndPreboundCompatibility(t *testing.T) {
	s, listener, files := fakeSocketSetup(t, netutil.Limits{})
	var commands []string
	s.ops.command = func(_ context.Context, args ...string) ([]byte, error) {
		commands = append(commands, strings.Join(args, " "))
		return nil, nil
	}
	bound, err := s.prepareListener()
	if err != nil || bound != listener || !files[s.socketPath] {
		t.Fatalf("valid setup failed: %v %v", bound, err)
	}
	if got := strings.Join(commands, "|"); got != "chown 1001:0 /fixture|chown 0:0 /fixture|chown 0:0 /fixture/winbind" {
		t.Fatalf("temporary grant/restore order changed: %q", got)
	}
	if stopErr := s.Stop(); stopErr != nil || files[s.socketPath] || !files["/fixture"] {
		t.Fatalf("cleanup removed unowned directory or retained socket: %v %v", stopErr, files)
	}
	prebound, err := NewServerWithListener(nil, "", &mockHandler{}, &setupTestListener{})
	if err != nil {
		t.Fatal(err)
	}
	prebound.ops.command = func(context.Context, ...string) ([]byte, error) {
		t.Fatal("prebound startup executed a command")
		return nil, nil
	}
	if _, err := prebound.prepareListener(); err != nil {
		t.Fatal(err)
	}
	if err := prebound.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestSocketCommandOutputAndCancelledRunner(t *testing.T) {
	output := &socketCommandOutput{}
	body := bytes.Repeat([]byte("x"), 16<<10)
	if count, err := output.Write(body); count != len(body) || err != nil || len(output.body) != 8<<10 {
		t.Fatal("command output bound changed")
	}
	if _, err := output.Write(body); err != nil || len(output.body) != 8<<10 {
		t.Fatal("output grew past its bound")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := runSocketCommand(ctx, "chown", "0:0", "/never-executed"); !errors.Is(err, context.Canceled) {
		t.Fatalf("runner lost cancellation: %v", err)
	}
}

func (*setupTestListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (*setupTestListener) Addr() net.Addr            { return &net.UnixAddr{Name: "fixture", Net: "unix"} }
func (l *setupTestListener) Close() error            { l.closed++; return l.closeErr }

func TestSocketCommandValidatesSudoOperands(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		args []string
		want bool
	}{
		{name: "ownership restore", args: []string{"chown", "0:0", "/run/example"}, want: true},
		{name: "temporary ownership", args: []string{"chown", "1000:0", "/run/with space"}, want: true},
		{name: "parent creation", args: []string{"mkdir", "-p", "/run/example"}, want: true},
		{name: "parent mode", args: []string{"chmod", "0755", "/run/example"}, want: true},
		{name: "socket removal", args: []string{"rm", "-f", "relative.sock"}, want: true},
		{name: "directory removal", args: []string{"rmdir", "/run/example"}, want: true},
		{name: "sudo option", args: []string{"-u", "root", "/bin/sh"}},
		{name: "recursive removal", args: []string{"rm", "-rf", "/run/example"}},
		{name: "option as path", args: []string{"rmdir", "--ignore-fail-on-non-empty"}},
		{name: "additional operand", args: []string{"mkdir", "-p", "/run/example", "/run/extra"}},
		{name: "unexpected group", args: []string{"chown", "1000:1000", "/run/example"}},
		{name: "embedded nul", args: []string{"rm", "-f", "/run/example\x00extra"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := validSocketCommand(tt.args); got != tt.want {
				t.Fatalf("validSocketCommand(%q) = %t, want %t", tt.args, got, tt.want)
			}
		})
	}
}

func TestSocketCleanupPreservesIndependentErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "owned-fixture"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	closeErr := errors.New("synthetic close failure")
	listener := &setupTestListener{closeErr: closeErr}
	s, err := NewServerWithListener(nil, filepath.Join(dir, "winbind"), &mockHandler{}, listener)
	if err != nil {
		t.Fatal(err)
	}
	s.createdDir = true
	err = s.Stop()
	if !errors.Is(err, closeErr) || !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("cleanup discarded an independent cause: %v", err)
	}
}
