package stracedecode

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/testutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func recordingTrace(t *testing.T, option string, version uint32, records ...testutil.TraceIO) string {
	t.Helper()
	if version != 0 {
		const versionReplySize = 12
		response := make([]byte, versionReplySize)
		binary.LittleEndian.PutUint32(response, versionReplySize)
		binary.LittleEndian.PutUint32(response[8:], version)
		records = append([]testutil.TraceIO{
			{Operation: "write", Data: makeRequestWithCmdAndUser(protocol.WinbindCmdInterfaceVersion, "wbinfo")},
			{Operation: "read", Data: response},
		}, records...)
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	var trace strings.Builder
	if option != "" {
		fmt.Fprintf(&trace, "execve(\"/usr/bin/wbinfo\", [\"wbinfo\", %q], 0x0) = 0\n", option)
	}
	for _, record := range records {
		size := len(record.Data)
		fmt.Fprintf(&trace, "%s(3, \"%s\", %d) = %d\n", record.Operation, replayEscaped(record.Data), size, size)
	}
	const name = "recording.strace"

	if err := root.WriteFile(name, []byte(trace.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

type interleavedReportWriter struct {
	bytes.Buffer
	onWrite func()
}

func (w *interleavedReportWriter) Write(p []byte) (int, error) {
	return w.WriteString(string(p))
}

func (w *interleavedReportWriter) WriteString(s string) (int, error) {
	if f := w.onWrite; f != nil {
		w.onWrite = nil
		f()
	}
	return w.Buffer.WriteString(s)
}

func TestShowRecordingMetadataInterleaving(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, option, command string
		version               uint32
		cmd                   uint32
	}{
		{name: "invocation", option: "--sid-to-uid=S-1-5-21", command: "WINBINDD_SID2XID", cmd: protocol.WinbindCmdPing},
		{name: "version", version: 31, command: "WINBINDD_PAM_AUTH", cmd: protocol.WinbindCmdLookupName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := testutil.TraceIO{Operation: "write", Data: makeRequestWithCmdAndUser(tc.cmd, "wbinfo")}
			outer := recordingTrace(t, tc.option, tc.version, request)
			inner := recordingTrace(t, "", 0, request)
			var want, nested bytes.Buffer
			show := func(out *reportOutput, path string) {
				t.Helper()
				if err := out.run(t.Context(), path, nil, nil, false, false); err != nil {
					t.Fatal(err)
				}
			}
			show(&reportOutput{out: &want}, outer)
			w := &interleavedReportWriter{onWrite: func() {
				show(&reportOutput{out: &nested}, inner)
			}}
			show(&reportOutput{out: w}, outer)
			if !strings.Contains(want.String(), tc.command) || strings.Contains(nested.String(), tc.command) {
				t.Fatalf("fixture does not distinguish recordings for %s", tc.command)
			}
			if w.String() != want.String() {
				t.Errorf("nested report changed outer recording's %s decoding", tc.name)
			}
		})
	}
}

func TestCompareRecordingMetadataAttributes(t *testing.T) {
	t.Parallel()

	record := func(domain string) testutil.TraceIO {
		raw := makeRequestWithCmdAndUser(protocol.WinbindCmdGetUserEntry, "wbinfo")
		copy(raw[800:], domain)
		return testutil.TraceIO{Operation: "write", Data: raw}
	}
	hinted := recordingTrace(t, "--getdcname=EXAMPLE", 0, record("REFERENCE"))
	plain := recordingTrace(t, "", 0, record("TARGET"))
	for _, tc := range []struct {
		name, ref, target string
		hintedReference   bool
	}{
		{name: "hinted reference", ref: hinted, target: plain, hintedReference: true},
		{name: "hinted target", ref: plain, target: hinted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			r := reportOutput{out: &out}
			if err := r.compareStrace(t.Context(), tc.ref, tc.target, nil, nil, false, false); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(out.String(), "\n")
			for i, line := range lines[:len(lines)-1] {
				if strings.Contains(line, "target_domain") {
					ref, target := line, lines[i+1]
					if !tc.hintedReference {
						ref, target = target, ref
					}
					if !strings.Contains(ref, `"REFERENCE"`) || !strings.Contains(target, "<missing>") {
						t.Errorf("target_domain should belong only to the hinted recording: %q / %q", line, lines[i+1])
					}
					return
				}
			}
			t.Error("comparison did not render the hinted recording's target_domain")
		})
	}
}
