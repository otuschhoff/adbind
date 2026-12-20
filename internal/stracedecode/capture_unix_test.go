//go:build unix

package stracedecode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestCaptureFIFO(t *testing.T) {
	const childEnv = "ADBIND_TEST_CAPTURE_FIFO"
	if good := os.Getenv(childEnv); good != "" {
		checkCaptureFIFO(t, good)
		return
	}
	t.Parallel()

	request := makeRequestWithCmdAndUser(protocol.WinbindCmdInterfaceVersion, "wbinfo")
	good := writeTraceText(t, fmt.Sprintf("write(3, \"%s\", %d) = %d\nread(3, \"%s\", 8) = 8\n",
		replayEscaped(request), len(request), len(request), replayEscaped(replayFrame(8))))
	// A regression traps the child in open or read, not the test runner.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCaptureFIFO$") //nolint:gosec // Re-exec only this test binary with fixed arguments.
	cmd.Env = append(os.Environ(), childEnv+"="+good)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err != nil {
		t.Fatalf("FIFO probe: context=%v command=%v\n%s", ctx.Err(), err, out)
	}
}

func checkCaptureFIFO(t *testing.T, good string) {
	t.Helper()

	dir := filepath.Dir(good)
	goodLink := filepath.Join(dir, "regular-link")
	if err := os.Symlink(filepath.Base(good), goodLink); err != nil {
		t.Fatal(err)
	}
	wantArgs, wantPackets, err := parseStrace(t.Context(), good)
	if err != nil {
		t.Fatal(err)
	}
	args, packets, err := parseStrace(t.Context(), goodLink)
	if err != nil || !reflect.DeepEqual(args, wantArgs) || !reflect.DeepEqual(packets, wantPackets) {
		t.Fatalf("regular symlink: args=%q packets=%+v err=%v", args, packets, err)
	}

	fifo := filepath.Join(dir, "no-writer")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	fifoLink := filepath.Join(dir, "fifo-link")
	if err := os.Symlink(filepath.Base(fifo), fifoLink); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{fifo, fifoLink} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			checkCaptureCommands(t, path, good)
		})
	}
}

func TestCaptureDevice(t *testing.T) {
	t.Parallel()

	args, packets, err := parseStrace(t.Context(), os.DevNull)
	var pathErr *os.PathError
	if !errors.Is(err, errNonRegularCapture) || !errors.As(err, &pathErr) || pathErr.Path != os.DevNull ||
		args != nil || packets != nil {
		t.Fatalf("device load: args=%q packets=%+v err=%v", args, packets, err)
	}
}

func checkCaptureCommands(t *testing.T, path, good string) {
	t.Helper()

	var output bytes.Buffer
	report := reportOutput{out: &output}
	dials := 0
	options := replayOptions{socket: filepath.Join(filepath.Dir(good), "unused.sock"), timeout: defaultReplayTimeout}
	ctx := t.Context()
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"show", func() error { return report.run(ctx, path, nil, nil, false, false) }},
		{"compare reference", func() error { return report.compareStrace(ctx, path, good, nil, nil, false, false) }},
		{"compare target", func() error { return report.compareStrace(ctx, good, path, nil, nil, false, false) }},
		{"live-test", func() error {
			return report.liveTestWithDial(ctx, options, path, nil, nil, false, false, nil,
				func(context.Context, string, string) (net.Conn, error) {
					dials++
					return nil, errors.New("unexpected replay dial")
				})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output.Reset()
			err := tc.run()
			var pathErr *os.PathError
			if !errors.Is(err, errNonRegularCapture) || !errors.As(err, &pathErr) || pathErr.Path != path {
				t.Fatalf("unexpected capture error: %v", err)
			}
			if output.Len() != 0 || dials != 0 {
				t.Fatalf("rejected capture produced %d report bytes and %d dials", output.Len(), dials)
			}
		})
	}
}
