//go:build unix

package krbdiag

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/internal/diagsignal"
)

func runSignalDiagnostic(cmd *cobra.Command) int {
	return diagsignal.Run(func(ctx context.Context) int { return diagnosticExitCode(ctx, cmd) })
}

const signalChildEnv = "ADBIND_KRBDIAG_SIGNAL_TEST_CHILD"

func TestDiagnosticSignals(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		args   []string
		signal syscall.Signal
		mode   string
	}{
		{name: "interrupt cancels legacy", args: []string{"legacy-discovery"}, signal: syscall.SIGINT, mode: "graceful"},
		{name: "terminate cancels tgs", args: []string{"tgs", "ldap/dc.example.test"}, signal: syscall.SIGTERM, mode: "graceful"},
		{name: "second signal terminates stall", args: []string{"legacy-discovery"}, signal: syscall.SIGINT, mode: "force"},
		{name: "normal return restores signals", args: []string{"legacy-discovery"}, signal: syscall.SIGTERM, mode: "restored"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runDiagnosticSignalChild(t, tt.mode, tt.signal, tt.args)
		})
	}
}

func runDiagnosticSignalChild(t *testing.T, mode string, sig syscall.Signal, args []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G204 -- Re-execute this test binary with fixed table arguments.
	cmd := exec.CommandContext(ctx, exe, append([]string{"-test.run=^TestDiagnosticSignalChild$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), signalChildEnv+"="+mode)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := input.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			t.Error(closeErr)
		}
	}()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if startErr := cmd.Start(); startErr != nil {
		t.Fatal(startErr)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			if waitErr := cmd.Wait(); waitErr == nil {
				t.Error("signal child unexpectedly exited successfully")
			}
		}
	}()

	lines := bufio.NewReader(stdout)
	if mode == "restored" {
		requireSignalChildLine(t, lines, "returned\n")
		sendDiagnosticSignal(t, cmd.Process, sig)
	} else {
		requireSignalChildLine(t, lines, "ready\n")
		sendDiagnosticSignal(t, cmd.Process, sig)
		requireSignalChildLine(t, lines, "canceled\n")
		if mode == "force" {
			sendDiagnosticSignal(t, cmd.Process, sig)
		} else {
			requireSignalChildLine(t, lines, "cleanup complete\n")
		}
	}
	waitErr := cmd.Wait()
	checkDiagnosticSignalExit(t, mode, sig, waitErr, stderr.String())
}

func requireSignalChildLine(t *testing.T, reader *bufio.Reader, want string) {
	t.Helper()
	got, err := reader.ReadString('\n')
	if err != nil || got != want {
		t.Fatalf("child output = %q, %v; want %q", got, err, want)
	}
}

func sendDiagnosticSignal(t *testing.T, process *os.Process, sig os.Signal) {
	t.Helper()
	if err := process.Signal(sig); err != nil {
		t.Fatal(err)
	}
}

func checkDiagnosticSignalExit(t *testing.T, mode string, sig syscall.Signal, err error, stderr string) {
	t.Helper()
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		t.Fatalf("child did not fail: %v, stderr=%q", err, stderr)
	}
	if mode != "graceful" {
		status, isWaitStatus := exit.Sys().(syscall.WaitStatus)
		wantStderr := ""
		if mode == "restored" {
			wantStderr = "fixture success\n"
		}
		if !isWaitStatus || !status.Signaled() || status.Signal() != sig || stderr != wantStderr {
			t.Fatalf("child did not restore %s behavior in %s mode: %v, stderr=%q", sig, mode, err, stderr)
		}
		return
	}
	if exit.ExitCode() != 1 || stderr != sig.String()+" signal received\n" {
		t.Fatalf("child did not report graceful cancellation: %v, stderr=%q", err, stderr)
	}
}

func TestDiagnosticSignalChild(t *testing.T) {
	mode := os.Getenv(signalChildEnv)
	if mode == "" {
		return
	}

	run := func(ctx context.Context) {
		if mode == "restored" {
			return
		}
		defer writeSignalChildLine(t, "cleanup complete")
		writeSignalChildLine(t, "ready")
		<-ctx.Done()
		if !errors.Is(diagnosticContextError(ctx), context.Canceled) {
			t.Fatal("signal cause does not preserve context cancellation")
		}
		writeSignalChildLine(t, "canceled")
		if mode == "force" {
			waitForTestSignal(t)
		}
	}
	command := newDiagnosticCommand(nil,
		func(ctx context.Context, _ *diagnosticProgress, _ string, _ bool) (string, error) {
			run(ctx)
			return "fixture success\n", diagnosticContextError(ctx)
		},
		func(ctx context.Context, _ *diagnosticProgress, _, _ string) (string, error) {
			run(ctx)
			return "fixture success\n", diagnosticContextError(ctx)
		},
	)
	for i, arg := range os.Args {
		if arg == "--" {
			command.SetArgs(os.Args[i+1:])
			status := runSignalDiagnostic(command)
			if mode == "restored" && status == 0 {
				writeSignalChildLine(t, "returned")
				waitForTestSignal(t)
			}
			os.Exit(status)
		}
	}
	t.Fatal("missing signal child arguments")
}

func waitForTestSignal(t *testing.T) {
	t.Helper()
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	t.Fatal("child stdin closed instead of receiving signal")
}

func writeSignalChildLine(t *testing.T, line string) {
	t.Helper()
	if _, err := fmt.Fprintln(os.Stdout, line); err != nil {
		t.Fatal(err)
	}
}
