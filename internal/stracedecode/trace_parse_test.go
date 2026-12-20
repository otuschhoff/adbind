package stracedecode

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func writeTraceText(t *testing.T, text string) string {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	const name = "recording.strace"
	if err := root.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

const shortTrace = "execve(\"/usr/bin/wbinfo\", [\"wbinfo\", \"--ping\"], 0x0) = 0\n\nwrite(3, \"\\001\\000\\377\", 3) = 3\n"

type traceReadFunc func([]byte) (int, error)

func (read traceReadFunc) Read(p []byte) (int, error) { return read(p) }

func TestDecodeStraceStringOctalBounds(t *testing.T) {
	t.Parallel()

	input := `"\777\12\1Z\1234\q"suffix`
	got, end, err := decodeStraceString(input, 1)
	const want = "\xff\n\x01ZS4q"
	if err != nil || string(got) != want || end != len(input)-len("suffix")-1 {
		t.Fatalf("decodeStraceString() = %q, %d, %v; want %q at closing quote", got, end, err, want)
	}
}

func TestScanStraceCancellation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		chunk      string
		readErr    error
		cancelRead int
		wantLine   int
	}{
		{name: "before first read", cancelRead: 0, wantLine: 1},
		{name: "buffered complete line", chunk: "write(3, \"\\001\", 1) = 1\n", cancelRead: 2, wantLine: 4},
		{name: "partial line", chunk: strings.Repeat("x", 4000), cancelRead: 2, wantLine: 4},
		{name: "unterminated line at EOF", chunk: "write(3, \"\\001\", 1) = 1", readErr: io.EOF, cancelRead: 2, wantLine: 4},
		{name: "read error during cancellation", readErr: iotest.ErrTimeout, cancelRead: 2, wantLine: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelRead == 0 {
				cancel()
			}
			reads := 0
			reader := traceReadFunc(func(p []byte) (int, error) {
				reads++
				if reads == 1 {
					return copy(p, shortTrace), nil
				}
				if reads == tc.cancelRead {
					cancel()
				}
				return copy(p, tc.chunk), tc.readErr
			})
			args, packets, err := scanStrace(ctx, "capture", reader)
			if !errors.Is(err, context.Canceled) || !strings.HasPrefix(err.Error(), fmt.Sprintf("capture:%d:", tc.wantLine)) {
				t.Fatalf("want located cancellation, got %v", err)
			}
			if args != nil || packets != nil || reads != tc.cancelRead {
				t.Fatalf("canceled scan retained results or read again: args=%d packets=%d reads=%d", len(args), len(packets), reads)
			}
		})
	}
}

func TestParseStraceExpiredDeadlineSkipsOpen(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	path := filepath.Join(t.TempDir(), "absent.strace")
	_, _, err := parseStrace(ctx, path)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), path) {
		t.Fatalf("want deadline with trace path, got %v", err)
	}
}

func TestParseStraceFullEscapedResponse(t *testing.T) {
	t.Parallel()

	const frameSize = protocol.NativeWinbindResponseSize + protocol.WinbindMaxExtraData
	frame := replayFrame(frameSize)
	extra := frame[protocol.NativeWinbindResponseSize:]
	for i := range extra {
		extra[i] = 0xff
	}
	encoded := replayEscaped(frame[:protocol.NativeWinbindResponseSize]) + strings.Repeat(`\377`, len(extra))
	trace := fmt.Sprintf("[pid 12345] read(3, \"%s\", %d) = %d <0.001234>\n", encoded, frameSize, frameSize)
	path := writeTraceText(t, trace)

	_, packets, err := parseStrace(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 1 || packets[0].op != "read" || packets[0].line != 1 || !bytes.Equal(packets[0].data, frame) {
		t.Fatal("maximum fully escaped response did not round-trip")
	}
}

func TestScanStraceLineLimit(t *testing.T) {
	t.Parallel()

	const prefix = `read(3, "\200", 1) = 1`
	// Keep the externally documented threshold independent of the scanner.
	const limit = 4_210_944
	exact := prefix + strings.Repeat(" ", limit-len(prefix))
	const marker = "never-echo-this-trace-text"
	oversized := exact[:limit+1-len(marker)] + marker
	for _, ending := range []struct {
		name, suffix string
	}{
		{"LF", "\n"},
		{"CRLF", "\r\n"},
		{"EOF", ""},
	} {
		t.Run(ending.name, func(t *testing.T) {
			_, packets, err := scanStrace(t.Context(), "test.strace", strings.NewReader(shortTrace+exact+ending.suffix))
			if err != nil {
				t.Fatal(err)
			}
			if len(packets) != 2 || packets[1].line != 4 || !bytes.Equal(packets[1].data, []byte{0x80}) {
				t.Fatal("exact-limit line did not decode at physical line 4")
			}

			args, packets, err := scanStrace(t.Context(), "test.strace", strings.NewReader(shortTrace+oversized+ending.suffix))
			if !errors.Is(err, bufio.ErrTooLong) || !strings.HasPrefix(err.Error(), "test.strace:4: strace line exceeds 4210944 bytes") ||
				strings.Contains(err.Error(), marker) {
				t.Fatalf("unexpected oversized diagnostic: %.150v", err)
			}
			if packets != nil || !slices.Equal(args, []string{"wbinfo", "--ping"}) {
				t.Fatal("oversized line returned packets or lost earlier invocation metadata")
			}
		})
	}

	// A bare CR at EOF occupies a byte even though ScanLines does not
	// expose it to the packet parser.
	if _, _, err := scanStrace(t.Context(), "test.strace", strings.NewReader(exact+"\r")); !errors.Is(err, bufio.ErrTooLong) {
		t.Fatalf("bare final CR should count toward the line limit: %v", err)
	}
}

func TestScanStraceReadAndParseFailures(t *testing.T) {
	t.Parallel()

	readErr := errors.New("injected read failure")
	for _, tc := range []struct {
		name   string
		input  io.Reader
		prefix string
		cause  error
	}{
		{"between lines", io.MultiReader(strings.NewReader(shortTrace), iotest.ErrReader(readErr)), "test.strace:4: read strace:", readErr},
		{"partial line", io.MultiReader(strings.NewReader(shortTrace+`read(3, "private`), iotest.ErrReader(readErr)), "test.strace:4: read strace:", readErr},
		{"malformed at EOF", strings.NewReader(shortTrace + `read(3, "private`), "test.strace:4: unterminated string", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, packets, err := scanStrace(t.Context(), "test.strace", tc.input)
			if err == nil || !strings.HasPrefix(err.Error(), tc.prefix) || strings.Contains(err.Error(), "private") || packets != nil {
				t.Fatalf("unexpected scan result: packets=%d, error=%.150v", len(packets), err)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("lost underlying I/O cause: %v", err)
			}
		})
	}
}

func TestOversizedTraceStopsBeforeReportOrDial(t *testing.T) {
	t.Parallel()

	request := makeRequestWithCmdAndUser(protocol.WinbindCmdInterfaceVersion, "wbinfo")
	recording := fmt.Sprintf("write(3, \"%s\", %d) = %d\nread(3, \"%s\", 8) = 8\n",
		replayEscaped(request), len(request), len(request), replayEscaped(replayFrame(8)))
	good := writeTraceText(t, recording)
	bad := writeTraceText(t, recording+strings.Repeat("x", maxTraceLineBytes+1)+"\n")
	var output bytes.Buffer
	report := reportOutput{out: &output}
	dials := 0
	options := replayOptions{socket: filepath.Join(t.TempDir(), "unused.sock"), timeout: defaultReplayTimeout}
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"show", func() error { return report.run(t.Context(), bad, nil, nil, false, false) }},
		{"compare reference", func() error { return report.compareStrace(t.Context(), bad, good, nil, nil, false, false) }},
		{"compare target", func() error { return report.compareStrace(t.Context(), good, bad, nil, nil, false, false) }},
		{"live-test", func() error {
			return report.liveTestWithDial(t.Context(), options, bad, nil, nil, false, false, nil,
				func(context.Context, string, string) (net.Conn, error) {
					dials++
					return nil, errors.New("unexpected replay dial")
				})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output.Reset()
			err := tc.run()
			if !errors.Is(err, bufio.ErrTooLong) || !strings.HasPrefix(err.Error(), bad+":3:") {
				t.Fatalf("unexpected command error: %.200v", err)
			}
			if output.Len() != 0 || dials != 0 {
				t.Fatalf("oversized trace produced %d report bytes and %d dials", output.Len(), dials)
			}
		})
	}
}
