package krbdiag

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/diagoutput"
)

const (
	unreachableSPN = "ldap/must-not-attempt"
	legacyMode     = "legacy-discovery"
	tgsMode        = "tgs"
	configFlag     = "--config"
)

func discardProgress(ctx context.Context) (context.Context, *diagnosticProgress) {
	return newDiagnosticProgress(ctx, io.Discard)
}

func TestProgressOrderingAndSeal(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	_, progress := newDiagnosticProgress(t.Context(), &out)
	defer progress.cancel()
	if err := progress.printf("direct %d", 1); err != nil {
		t.Fatal(err)
	}
	cfg, kt, _ := diagnosticKDCFixture(t, "127.0.0.1:88", 1)
	cl, err := newDiagnosticKerberos(nil, "fixture", "EXAMPLE.TEST", kt, cfg, progress.client)
	if err != nil {
		t.Fatal(err)
	}
	cl.Log("client message")
	cl.Destroy()
	if err := progress.finish(nil); err != nil {
		t.Fatal(err)
	}
	cl.Log("late renewal callback")
	stamp := `[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} `
	want := regexp.MustCompile("^" + stamp + "direct 1\nKERBEROS-DIAG: " + stamp +
		"client message\nKERBEROS-DIAG: " + stamp + "client destroyed\n$")
	if got := out.String(); !want.MatchString(got) {
		t.Fatalf("unexpected progress output: %q", got)
	}
}

func TestFirstProgressFailureStopsConfiguration(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{legacyMode, tgsMode} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			sinkErr := errors.New("failed progress sink")
			out := &progressTestWriter{err: sinkErr, calls: 0}
			cmd := newDiagnosticCommand(nil, runLegacyDiscovery, runTGS)
			cmd.SetErr(out)
			args := []string{mode, configFlag, "nonexistent-config.yaml"}
			if mode == tgsMode {
				args = append(args, "ldap/dc.example.test")
			}
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(t.Context())
			if !errors.Is(err, sinkErr) || errors.Is(err, io.ErrShortWrite) || out.calls != 1 {
				t.Fatalf("expected only the first output failure, got %v with %d writes", err, out.calls)
			}
			if got := err.Error(); strings.Contains(got, "failed to load configuration") {
				t.Fatalf("configuration opened after failed progress: %v", err)
			}
		})
	}
}

func TestKerberosProgressFailureStopsFallbackAndJoinsCleanup(t *testing.T) {
	t.Parallel()
	out := new(progressTestWriter) // A short write without an error.
	operationErr := errors.New("fixture operation failed")
	cleanupErr := errors.New("fixture cleanup failed")
	attempts := 0
	cmd := newDiagnosticCommand(nil, runLegacyDiscovery,
		func(ctx context.Context, progress *diagnosticProgress, _, _ string) (_ string, err error) {
			cfg, kt, _ := diagnosticKDCFixture(t, "127.0.0.1:88", 1)
			cl, err := newDiagnosticKerberos(nil, "fixture", "EXAMPLE.TEST", kt, cfg, progress.client)
			if err != nil {
				return "", err
			}
			defer func() {
				cl.Destroy()
				err = errors.Join(err, cleanupErr)
			}()
			_, err = trySPNCandidates(ctx, []string{"first", "second"}, "fixture fallback", func(string) error {
				attempts++
				cl.Log("client swallowed output error")
				return operationErr
			})
			return "must not report success\n", err
		})
	cmd.SetArgs([]string{tgsMode, "fixture"})
	cmd.SetErr(out)
	err := cmd.ExecuteContext(t.Context())
	for _, cause := range []error{io.ErrShortWrite, operationErr, cleanupErr} {
		if !errors.Is(err, cause) {
			t.Errorf("missing cause %v in %v", cause, err)
		}
	}
	if out.calls != 1 || attempts != 1 {
		t.Fatalf("failed progress replayed or admitted more work: %d writes, %d attempts", out.calls, attempts)
	}
}

func TestPreCanceledProgressPreservesCause(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("fixture cancellation")
	cancel(cause)
	out := new(progressTestWriter)
	_, progress := newDiagnosticProgress(ctx, out)
	defer progress.cancel()
	progress.client.Print("attempted callback")
	err := progress.finish(nil)
	if !errors.Is(err, cause) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
	diagoutput.PrintError(ctx, out, err)
	if out.calls != 0 {
		t.Fatalf("wrote to sink after cancellation: %d times", out.calls)
	}
}

func TestDestroyProgressFailureSuppressesSuccess(t *testing.T) {
	t.Parallel()
	sinkErr := errors.New("destroy log failed")
	out := &progressTestWriter{err: sinkErr, calls: 0}
	cmd := newDiagnosticCommand(nil, runLegacyDiscovery,
		func(_ context.Context, progress *diagnosticProgress, _, _ string) (string, error) {
			cfg, kt, _ := diagnosticKDCFixture(t, "127.0.0.1:88", 1)
			cl, err := newDiagnosticKerberos(nil, "fixture", "EXAMPLE.TEST", kt, cfg, progress.client)
			if err != nil {
				return "", err
			}
			defer cl.Destroy()
			return "unwritten final report\n", nil
		})
	cmd.SetArgs([]string{tgsMode, "fixture"})
	cmd.SetErr(out)
	if err := cmd.ExecuteContext(t.Context()); !errors.Is(err, sinkErr) || out.calls != 1 {
		t.Fatalf("expected a cleanup progress failure and no report, got %v with %d writes", err, out.calls)
	}
}

type progressTestWriter struct {
	err   error
	calls int
}

func (w *progressTestWriter) Write([]byte) (int, error) {
	w.calls++
	return 0, w.err
}
