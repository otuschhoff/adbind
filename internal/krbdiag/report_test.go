package krbdiag

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/internal/diagoutput"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

func diagnosticExitCode(ctx context.Context, cmd *cobra.Command) int {
	if err := cmd.ExecuteContext(ctx); err != nil {
		diagoutput.PrintError(ctx, cmd.ErrOrStderr(), err)
		return 1
	}
	return 0
}

type reportWriterFunc func([]byte) (int, error)

func (f reportWriterFunc) Write(p []byte) (int, error) { return f(p) }

func TestDiagnosticCommandReport(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"legacy-discovery"}, {"tgs", "ldap/dc.example.test"}} {
		t.Run(args[0], func(t *testing.T) {
			t.Parallel()
			testDiagnosticCommandReport(t, args)
		})
	}
}

func testDiagnosticCommandReport(t *testing.T, args []string) {
	t.Helper()
	writeFailure := &os.PathError{Op: "write", Path: "diagnostic-stderr", Err: io.ErrClosedPipe}
	cleanupFailure := &os.PathError{Op: "remove", Path: "private-krb5.conf", Err: os.ErrPermission}
	for _, test := range []struct {
		name        string
		operation   error
		write       error
		short       bool
		broken      bool
		wantStatus  int
		wantReports int
	}{
		{name: "success", wantReports: 1},
		{name: "write failure", write: writeFailure, wantStatus: 1, wantReports: 1},
		{name: "short write", short: true, wantStatus: 1, wantReports: 1},
		{name: "stderr unavailable", broken: true, wantStatus: 1, wantReports: 1},
		{name: "cleanup failure suppresses report", operation: cleanupFailure, wantStatus: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			run := func() (string, error) { return "fixture final report\n", test.operation }
			command := newDiagnosticCommand(nil,
				func(context.Context, *diagnosticProgress, string, bool) (string, error) { return run() },
				func(context.Context, *diagnosticProgress, string, string) (string, error) { return run() },
			)
			var stdout, stderr bytes.Buffer
			reports := 0
			command.SetOut(&stdout)
			command.SetErr(reportWriterFunc(func(p []byte) (int, error) {
				if string(p) == "fixture final report\n" {
					reports++
					if test.write != nil {
						return 0, test.write
					}
					if test.short {
						return len(p) - 1, nil
					}
				}
				if test.broken {
					return 0, writeFailure
				}
				return stderr.Write(p)
			}))
			command.SetArgs(args)
			if status := diagnosticExitCode(t.Context(), command); status != test.wantStatus ||
				reports != test.wantReports || stdout.Len() != 0 {
				t.Fatalf("exit=%d report attempts=%d stdout=%q stderr=%q", status, reports, stdout.String(), stderr.String())
			}
			switch {
			case test.operation != nil && !strings.Contains(stderr.String(), test.operation.Error()):
				t.Fatalf("missing cleanup error: %q", stderr.String())
			case test.write != nil && !strings.Contains(stderr.String(), test.write.Error()):
				t.Fatalf("missing write error: %q", stderr.String())
			case test.short && !strings.Contains(stderr.String(), io.ErrShortWrite.Error()):
				t.Fatalf("missing short-write error: %q", stderr.String())
			case test.broken && stderr.Len() != 0:
				t.Fatalf("unavailable stderr emitted output: %q", stderr.String())
			case test.wantStatus == 0 && stderr.String() != "fixture final report\n":
				t.Fatalf("unexpected success report: %q", stderr.String())
			}
		})
	}
}

func TestFormatTGSReport(t *testing.T) {
	t.Parallel()

	ticket := &messages.Ticket{Realm: "EXAMPLE.TEST"}
	ticket.EncPart.EType = 18
	ticket.EncPart.KVNO = 42
	ticket.EncPart.Cipher = []byte("secret-bytes")
	const want = "[KRB5] TGS-REP spn=ldap/dc.example.test realm=EXAMPLE.TEST etype=18 kvno=42 (expires: later)\n\n" +
		"[SUCCESS] TGS ticket acquired successfully\nSPN: ldap/dc.example.test@EXAMPLE.TEST\nRealm: EXAMPLE.TEST\n" +
		"Encryption type: 18\nKey version number: 42\nExpires: later\nEncrypted part length: 12 bytes\nSession key type: 17\n"
	checkReportLines(t, formatTGSReport("ldap/dc.example.test@EXAMPLE.TEST", ticket, 17, "later"), want)
	checkReportLines(t, formatDiagnosticReport("GSSAPI bind: OK"), "GSSAPI bind: OK\n")
}

func checkReportLines(t *testing.T, report, want string) {
	t.Helper()
	const stamp = "2006/01/02 15:04:05 "
	withoutTime := strings.Builder{}
	for line := range strings.SplitSeq(strings.TrimSuffix(report, "\n"), "\n") {
		if len(line) < len(stamp) || line[len(stamp)-1] != ' ' {
			t.Fatalf("missing timestamp prefix: %q", line)
		}
		if _, err := time.Parse(stamp, line[:len(stamp)]); err != nil {
			t.Fatalf("invalid timestamp prefix: %v", err)
		}
		withoutTime.WriteString(line[len(stamp):])
		withoutTime.WriteByte('\n')
	}
	if withoutTime.String() != want || !strings.HasSuffix(report, "\n") {
		t.Fatalf("report without timestamps:\n%s\nwant:\n%s", withoutTime.String(), want)
	}
}

func TestDiagnosticReportPreservesWriteCause(t *testing.T) {
	t.Parallel()
	failure := &os.PathError{Op: "write", Path: "diagnostic-stderr", Err: io.ErrClosedPipe}
	out := reportWriterFunc(func(p []byte) (int, error) { return len(p) - 1, failure })
	err := reportDiagnosticResult(t.Context(), out, "fixture\n")
	got, ok := errors.AsType[*os.PathError](err)
	if !ok || got != failure || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("report discarded the typed partial-write cause: %v", err)
	}
}
