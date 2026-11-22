package diagoutput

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

	"github.com/otuschhoff/adbind/internal/diagsignal"
)

const (
	reportChildEnv = "ADBIND_DIAGOUTPUT_CHILD"
	reportPrefix   = "REPORT:"
)

func TestInheritedPipeReportSignal(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"stdout", "stderr", "error"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			testInheritedPipeSignal(t, mode)
		})
	}
}

func testInheritedPipeSignal(t *testing.T, mode string) {
	t.Helper()
	r, w := testPipe(t)
	before := pipeFlags(t, w)
	if before&unix.O_NONBLOCK != 0 {
		t.Fatal("fixture must inherit a blocking write descriptor")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// #nosec G204 G702 -- Re-execute only the current test binary with a fixed selector.
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInheritedPipeReportChild$")
	child.Env = append(os.Environ(), reportChildEnv+"="+mode)
	child.Stdout, child.Stderr = w, w
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = child.Wait() //nolint:errcheck // The primary fixture failure is already reported.
		}
	}()
	expectReportPrefix(t, r)
	if got := pipeFlags(t, w); got != before {
		t.Errorf("inherited pipe flags changed in flight: %#x -> %#x", before, got)
	}
	if err := child.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err := child.Wait() // Do not drain the pipe before observing exit.
	waited = true
	if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 1 || ctx.Err() != nil {
		t.Fatalf("blocked report did not exit gracefully with status 1: %v (context: %v)", err, ctx.Err())
	}
	if got := pipeFlags(t, w); got != before {
		t.Errorf("inherited pipe flags changed after exit: %#x -> %#x", before, got)
	}
	checkPipeSuffix(t, r, w)
}

func expectReportPrefix(t *testing.T, r *os.File) {
	t.Helper()
	if err := r.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	prefix := make([]byte, len(reportPrefix))
	if _, err := io.ReadFull(r, prefix); err != nil || string(prefix) != reportPrefix {
		t.Fatalf("report did not start: %q, %v", prefix, err)
	}
}

func checkPipeSuffix(t *testing.T, r, w *os.File) {
	t.Helper()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r)
	if err != nil || len(data) == 0 || len(data) >= 1<<20 || strings.Trim(string(data), "x") != "" {
		t.Fatalf("expected only a partial report without replay or stderr error: bytes=%d readErr=%v", len(data), err)
	}
}

func TestInheritedPipeReportChild(_ *testing.T) {
	mode := os.Getenv(reportChildEnv)
	if mode == "" {
		return
	}
	out := os.Stdout
	if mode == "stderr" {
		out = os.Stderr
	}
	os.Exit(diagsignal.Run(func(ctx context.Context) int {
		if mode == "error" {
			PrintError(ctx, os.Stderr, errors.New(reportPrefix+strings.Repeat("x", 1<<20)))
			return 1
		}
		err := WriteReport(ctx, out, reportPrefix+strings.Repeat("x", 1<<20))
		if err == nil {
			return 0
		}
		if !errors.Is(err, context.Canceled) {
			return 2
		}
		PrintError(ctx, os.Stderr, err)
		return 1
	}))
}

func TestCanceledErrorOnNativePipe(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		full bool
	}{
		{name: "writable"},
		{name: "full", full: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, w := testPipe(t)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			const message = "diagnostic canceled"
			want := message + "\n"
			if tc.full {
				want = strings.Repeat("x", pipeControl(t, w, unix.F_GETPIPE_SZ))
				if _, err := io.WriteString(w, want); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			// A watchdog drains the baseline's blocking write only if the
			// printer fails to return with the pipe still undrained.
			done := make(chan struct{})
			go func() {
				defer close(done)
				PrintError(ctx, w, errors.New(message))
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				if _, err := io.CopyN(io.Discard, r, int64(len(want))); err != nil {
					t.Fatal(err)
				}
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("canceled error did not return after draining stderr")
				}
				t.Fatal("canceled error blocked on stderr")
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := r.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil || string(got) != want {
				t.Fatalf("unexpected canceled error output: bytes=%d readErr=%v", len(got), err)
			}
		})
	}
}

func TestNativePipeReaderGone(t *testing.T) {
	// A concurrent fork can briefly inherit the reader before close-on-exec.
	r, w := testPipe(t)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := WriteReport(t.Context(), w, "report"); !errors.Is(err, unix.EPIPE) && !errors.Is(err, unix.ENXIO) {
		t.Fatalf("reader loss not preserved: %v", err)
	}
}

func TestNativePipeSuccessfulReport(t *testing.T) {
	t.Parallel()
	r, w := testPipe(t)
	const report = "a final diagnostic report\n"
	if err := WriteReport(t.Context(), w, report); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, report); err != nil {
		t.Fatalf("original writer was closed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r)
	if err != nil || string(data) != report+report {
		t.Fatalf("report output = %q, err = %v", data, err)
	}
}

func TestFullNativePipeDeadline(t *testing.T) {
	t.Parallel()
	r, w := testPipe(t)
	capacity := pipeControl(t, w, unix.F_GETPIPE_SZ)
	filler := strings.Repeat("x", capacity)
	if _, err := io.WriteString(w, filler); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("report output deadline")
	ctx, cancel := context.WithTimeoutCause(t.Context(), 100*time.Millisecond, cause)
	defer cancel()
	err := WriteReport(ctx, w, "undelivered")
	if !errors.Is(err, cause) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("full pipe lost deadline cause: %v", err)
	}
	// A leaked private writer prevents EOF. The external test timeout is not
	// the mechanism that unblocks the report itself.
	if setReadDeadlineErr := r.SetReadDeadline(time.Now().Add(time.Second)); setReadDeadlineErr != nil {
		t.Fatal(setReadDeadlineErr)
	}
	if closeErr := w.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	data, err := io.ReadAll(r)
	if err != nil || string(data) != filler {
		t.Fatalf("full pipe output changed or writer did not drain: bytes=%d err=%v", len(data), err)
	}
}

func testPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(fds[0], true); err != nil {
		t.Fatal(errors.Join(err, unix.Close(fds[0]), unix.Close(fds[1])))
	}
	r := os.NewFile(uintptr(fds[0]), "report reader")
	w := os.NewFile(uintptr(fds[1]), "report writer")
	t.Cleanup(func() {
		for _, f := range []*os.File{r, w} {
			if err := f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				t.Error(err)
			}
		}
	})
	return r, w
}

func pipeFlags(t *testing.T, w *os.File) int {
	t.Helper()
	return pipeControl(t, w, unix.F_GETFL)
}

func pipeControl(t *testing.T, w *os.File, cmd int) int {
	t.Helper()
	raw, err := w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags int
	var flagErr error
	if err := raw.Control(func(fd uintptr) { flags, flagErr = unix.FcntlInt(fd, cmd, 0) }); err != nil {
		t.Fatal(err)
	}
	if flagErr != nil {
		t.Fatal(flagErr)
	}
	return flags
}
