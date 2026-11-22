//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	progressChildEnv = "ADBIND_KRBDIAG_PROGRESS_CHILD"
	clientLogMode    = "client-log"
	progressBodySize = 1 << 20
)

func TestInheritedPipeProgressSignal(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{legacyMode, tgsMode, clientLogMode} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			testInheritedProgress(t, mode)
		})
	}
}

func testInheritedProgress(t *testing.T, mode string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	t.Cleanup(func() { _ = w.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	before := progressPipeFlags(t, w, true)
	// #nosec G204 G702 -- Re-execute only the current test binary with a fixed selector.
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInheritedPipeProgressChild$")
	child.Env = append(os.Environ(), progressChildEnv+"="+mode)
	child.Stdout, child.Stderr = w, w
	if startErr := child.Start(); startErr != nil {
		t.Fatal(startErr)
	}
	t.Cleanup(func() {
		cancel()
		if child.ProcessState == nil {
			_ = child.Wait() //nolint:errcheck // The primary fixture failure is already reported.
		}
	})
	expectProgressPrefix(t, r, mode)
	checkProgressPipeFlags(t, w, before)
	if signalErr := child.Process.Signal(syscall.SIGTERM); signalErr != nil {
		t.Fatal(signalErr)
	}
	err = child.Wait() // Do not drain even when stdout and stderr alias.
	if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 1 || ctx.Err() != nil {
		t.Fatalf("blocked progress did not exit gracefully with status 1: %v (context: %v)", err, ctx.Err())
	}
	checkProgressPipeFlags(t, w, before)
	checkProgressRemainder(t, r, w)
}

func expectProgressPrefix(t *testing.T, r *os.File, mode string) {
	t.Helper()
	if err := r.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	header, label := "", "Loading configuration from: "
	if mode == clientLogMode {
		header, label = "KERBEROS-DIAG: ", "fixture: "
	}
	prefix := make([]byte, len(header)+len("2006/01/02 15:04:05 ")+len(label))
	if _, err := io.ReadFull(r, prefix); err != nil {
		t.Fatalf("progress didn't reach the inherited pipe: %q, %v", prefix, err)
	}
	if text := string(prefix); !strings.HasPrefix(text, header) || !strings.HasSuffix(text, label) {
		t.Fatalf("unexpected progress prefix: %q", prefix)
	}
}

func checkProgressRemainder(t *testing.T, r, w *os.File) {
	t.Helper()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(r)
	if err != nil || len(body) == 0 || len(body) >= progressBodySize || strings.Trim(string(body), "x") != "" {
		t.Fatalf("expected only a partial progress line, without replay or error output: bytes=%d, err=%v", len(body), err)
	}
}

func checkProgressPipeFlags(t *testing.T, w *os.File, before int) {
	t.Helper()
	if got := progressPipeFlags(t, w, false); got != before || got&unix.O_NONBLOCK != 0 {
		t.Errorf("inherited pipe is not unchanged and blocking: %#x -> %#x", before, got)
	}
}

func progressPipeFlags(t *testing.T, w *os.File, makeBlocking bool) int {
	t.Helper()
	raw, err := w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags int
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		if makeBlocking {
			controlErr = unix.SetNonblock(int(fd), false)
		}
		if controlErr == nil {
			flags, controlErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if controlErr != nil {
		t.Fatal(controlErr)
	}
	return flags
}

func TestInheritedPipeProgressChild(t *testing.T) {
	mode := os.Getenv(progressChildEnv)
	if mode == "" {
		return
	}
	line := strings.Repeat("x", progressBodySize)
	tgs := runTGS
	if mode == clientLogMode {
		mode = tgsMode
		tgs = func(ctx context.Context, progress *diagnosticProgress, _, _ string) (string, error) {
			cfg, kt, _ := diagnosticKDCFixture(t, "127.0.0.1:88", 1)
			cl, err := newDiagnosticKerberos("fixture", "EXAMPLE.TEST", kt, cfg, progress.client)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cl.Destroy()
				if !errors.Is(diagnosticContextError(ctx), context.Canceled) {
					t.Fatal("client cleanup did not observe cancellation")
				}
			}()
			cl.Log("fixture: %s", line)
			return "unexpected report\n", nil
		}
	}
	cmd := newDiagnosticCommand(runLegacyDiscovery, tgs)
	args := []string{mode, configFlag, line}
	if mode == tgsMode {
		args = append(args, "ldap/dc.example.test")
	}
	cmd.SetArgs(args)
	os.Exit(runSignalDiagnostic(cmd))
}
