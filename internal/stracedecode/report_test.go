package stracedecode

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fatih/color"

	"github.com/otuschhoff/adbind/internal/testutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestStyledReportUsesFullReset(t *testing.T) {
	previous := color.NoColor
	color.NoColor = false
	t.Cleanup(func() { color.NoColor = previous })
	style := color.New(color.FgYellow, color.Bold, color.Underline)
	style.EnableColor()

	var out bytes.Buffer
	report := &reportOutput{out: &out}
	report.printStyled(style, "field\n")
	if got, want := out.String(), "\x1b[33;1;4mfield\n\x1b[0m"; got != want || report.err != nil {
		t.Fatalf("styled field = %q, want %q; err=%v", got, want, report.err)
	}
}

type reportFaultWriter struct {
	bytes.Buffer
	match    string
	fail     error
	failures int
}

func (w *reportFaultWriter) Write(p []byte) (int, error) { return w.WriteString(string(p)) }

func (w *reportFaultWriter) WriteString(text string) (int, error) {
	if w.failures != 0 || strings.Contains(text, w.match) {
		w.failures++
		n, err := w.Buffer.WriteString(text[:len(text)/2])
		return n, errors.Join(err, w.fail)
	}
	return w.Buffer.WriteString(text)
}

func TestOfflineReportOutputFailure(t *testing.T) {
	path := syntheticReferenceTrace(t, "wbinfo-r")
	for _, mode := range []string{"show", "compare"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{mode, "--file", path}
			if mode == "compare" {
				args = append(args, "--ref-file", path)
			}
			var healthy, stderr bytes.Buffer
			cmd := newCommand(nil)
			cmd.SetArgs(args)
			cmd.SetOut(&healthy)
			cmd.SetErr(&stderr)
			if err := cmd.Execute(); err != nil || !strings.Contains(healthy.String(), "packet 1:") || stderr.Len() != 0 {
				t.Fatalf("healthy report missing packets or has diagnostics: stdout=%q stderr=%q err=%v",
					healthy.String(), stderr.String(), err)
			}

			for _, tc := range []struct {
				name  string
				match string
				fail  error
				want  error
			}{
				{name: "closed output", fail: io.ErrClosedPipe, want: io.ErrClosedPipe},
				{name: "short packet output", match: "packet 1:", want: io.ErrShortWrite},
			} {
				t.Run(tc.name, func(t *testing.T) {
					out := &reportFaultWriter{match: tc.match, fail: tc.fail}
					stderr.Reset()
					cmd := newCommand(nil)
					cmd.SetArgs(args)
					cmd.SetOut(out)
					cmd.SetErr(&stderr)
					err := cmd.Execute()
					if !errors.Is(err, tc.want) || out.failures != 1 ||
						!strings.Contains(stderr.String(), "write decoder report") ||
						strings.Contains(out.String(), "Usage:") || !strings.HasPrefix(healthy.String(), out.String()) {
						t.Fatalf("output failure not reported cleanly: stdout=%q stderr=%q err=%v",
							out.String(), stderr.String(), err)
					}
				})
			}
		})
	}
}

type reportReplayConn struct {
	net.Conn
	responses *bytes.Reader
	writes    int
	closes    int
}

func (c *reportReplayConn) SetDeadline(time.Time) error { return nil }
func (c *reportReplayConn) Read(p []byte) (int, error)  { return c.responses.Read(p) }
func (c *reportReplayConn) Write(p []byte) (int, error) {
	c.writes++
	return len(p), nil
}

func (c *reportReplayConn) Close() error {
	c.closes++
	return nil
}

func TestReplayRecordingMetadataSurvivesInterleavedShow(t *testing.T) {
	t.Parallel()

	request := makeRequestWithCmdAndUser(protocol.WinbindCmdLookupName, "wbinfo")
	response := replayFrame(4008)
	write := testutil.TraceIO{Operation: "write", Data: request}
	path := recordingTrace(t, "", 31, write, testutil.TraceIO{Operation: "read", Data: response})
	other := recordingTrace(t, "", 33, write)
	var out bytes.Buffer
	report := reportOutput{out: &out}
	peer := &reportReplayConn{responses: bytes.NewReader(response)}
	conn := &recordingConn{Conn: peer}
	dials := 0
	options := replayOptions{socket: filepath.Join(t.TempDir(), "target"), timeout: time.Second, allowSensitive: true}
	err := report.liveTestWithDial(t.Context(), options, path, nil, map[uint32]bool{protocol.WinbindCmdLookupName: true}, true, false, nil,
		func(context.Context, string, string) (net.Conn, error) {
			dials++
			nested := reportOutput{out: io.Discard}
			return conn, nested.run(t.Context(), other, nil, nil, false, false)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if dials != 1 || len(conn.writes) != 1 || peer.closes != 1 {
		t.Fatalf("dials=%d writes=%d closes=%d; want 1/1/1", dials, len(conn.writes), peer.closes)
	}
	want := bytes.Clone(request)
	binary.LittleEndian.PutUint32(want[4:8], protocol.WinbindCmdPAMAuth)
	if !bytes.Equal(conn.writes[0], want) {
		t.Error("nested show changed the request sent from the version 31 reference")
	}
}

func TestReplayReportOutputFailureStopsBeforeNextExchange(t *testing.T) {
	request := makeRequestWithCmdAndUser(protocol.WinbindCmdGetUserByName, "synthetic")
	response := replayFrame(4008)
	path := testutil.WriteSyntheticStrace(t,
		testutil.TraceIO{Operation: "write", Data: request},
		testutil.TraceIO{Operation: "read", Data: response},
		testutil.TraceIO{Operation: "write", Data: request},
		testutil.TraceIO{Operation: "read", Data: response},
	)
	for _, tc := range []struct {
		name       string
		match      string
		wantWrites int
	}{
		{name: "before first exchange", match: "Sending", wantWrites: 0},
		{name: "after first exchange", match: "matches reference", wantWrites: 1},
		{name: "final summary", match: "pairs matched", wantWrites: 2},
		{name: "healthy output", match: "never matched by renderer", wantWrites: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := &reportFaultWriter{match: tc.match, fail: io.ErrClosedPipe}
			report := &reportOutput{out: out}
			conn := &reportReplayConn{responses: bytes.NewReader(bytes.Repeat(response, 2))}
			dials := 0
			options := replayOptions{socket: filepath.Join(t.TempDir(), "target"), timeout: time.Second}
			err := report.liveTestWithDial(t.Context(), options, path, nil, nil, true, false, nil,
				func(context.Context, string, string) (net.Conn, error) {
					dials++
					return conn, nil
				},
			)
			if tc.name == "healthy output" {
				if err != nil || !strings.Contains(out.String(), "2 request/response pairs matched") {
					t.Fatalf("healthy replay report: err=%v output=%q", err, out.String())
				}
			} else if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("replay report failure lost its cause: %v", err)
			}
			if dials != 1 || conn.writes != tc.wantWrites || conn.closes != 1 {
				t.Fatalf("dials=%d writes=%d closes=%d; want 1/%d/1", dials, conn.writes, conn.closes, tc.wantWrites)
			}
		})
	}
}
