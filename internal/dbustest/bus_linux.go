//go:build linux

// Package dbustest owns isolated test buses, never the host system bus.
package dbustest

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Start launches an isolated private D-Bus and returns its socket path.
func Start(t testing.TB) string {
	t.Helper()
	socket := filepath.Join(SocketDirectory(t), "bus")
	cmd := exec.Command("dbus-daemon", "--session", "--nofork", "--address=unix:path="+socket, "--print-address=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if startErr := cmd.Start(); startErr != nil {
		t.Fatal(startErr)
	}
	t.Cleanup(func() {
		if signalErr := cmd.Process.Signal(os.Interrupt); signalErr != nil && !errors.Is(signalErr, os.ErrProcessDone) {
			t.Error(signalErr)
		}
		if waitErr := cmd.Wait(); waitErr != nil && !isInterruptExit(waitErr) {
			t.Error(waitErr)
		}
	})
	reader, ok := stdout.(interface{ SetReadDeadline(time.Time) error })
	if !ok {
		t.Fatal("private bus startup pipe does not support a deadline")
	}
	if deadlineErr := reader.SetReadDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	address, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || !strings.HasPrefix(address, "unix:path="+socket) {
		t.Fatalf("private bus startup: %q %v", address, err)
	}
	return socket
}

func isInterruptExit(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	return ok && status.Signal() == syscall.SIGINT
}

// SocketDirectory creates a short temporary directory for an isolated Unix socket.
func SocketDirectory(t testing.TB) string {
	t.Helper()
	// Unix socket paths must stay short even with a deeply nested TMPDIR.
	path, err := os.MkdirTemp("/tmp", "adbind-dbus-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(path); err != nil {
			t.Error(err)
		}
	})
	return path
}
