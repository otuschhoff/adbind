package stracedecode

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestGeneratedHelpOutputFailure(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "implicit root"},
		{name: "root flag", args: []string{"--help"}},
		{name: "child flag", args: []string{"live-test", "--help"}},
		{name: "help command", args: []string{"help", "compare"}},
		{name: "help command itself", args: []string{"help", "--help"}},
		{name: "completion help", args: []string{"completion", "bash", "--help"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			healthy := newCommand(nil)
			healthy.SetArgs(append([]string{}, tc.args...))
			var help, stderr bytes.Buffer
			healthy.SetOut(&help)
			healthy.SetErr(&stderr)
			if err := healthy.Execute(); err != nil || !strings.Contains(help.String(), "Usage:") || stderr.Len() != 0 {
				t.Fatalf("healthy help: error=%v stdout=%q stderr=%q", err, help.String(), stderr.String())
			}

			for _, fault := range []struct {
				name  string
				write error
				want  error
			}{
				{name: "write error", write: io.ErrClosedPipe, want: io.ErrClosedPipe},
				{name: "short write", want: io.ErrShortWrite},
			} {
				t.Run(fault.name, func(t *testing.T) {
					cmd := newCommand(nil)
					cmd.SetArgs(append([]string{}, tc.args...))
					out := &reportFaultWriter{fail: fault.write}
					var diagnostics bytes.Buffer
					cmd.SetOut(out)
					cmd.SetErr(&diagnostics)
					if err := cmd.Execute(); !errors.Is(err, fault.want) {
						t.Errorf("help error = %v, want %v", err, fault.want)
					}
					if out.failures != 1 || strings.Count(diagnostics.String(), fault.want.Error()) != 1 {
						t.Errorf("failed help writes = %d, diagnostics = %q", out.failures, diagnostics.String())
					}
				})
			}
		})
	}
}

func TestGeneratedErrorUsageRetainsCommandError(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		args  []string
		want  string
		fail  error
		cause error
	}{
		{
			name: "command error", args: []string{"show"}, want: "--file is required",
			fail: io.ErrClosedPipe, cause: io.ErrClosedPipe,
		},
		{
			name: "flag error with short usage", args: []string{"compare", "--invalid"}, want: "unknown flag: --invalid",
			cause: io.ErrShortWrite,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newCommand(nil)
			cmd.SetArgs(tc.args)
			out := &reportFaultWriter{match: "Usage:", fail: tc.fail}
			var diagnostics bytes.Buffer
			cmd.SetOut(out)
			cmd.SetErr(&diagnostics)
			err := cmd.Execute()
			if !errors.Is(err, tc.cause) || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("usage error = %v, want %q and %v", err, tc.want, tc.cause)
			}
			if out.failures != 1 || strings.Count(diagnostics.String(), tc.want) != 1 ||
				strings.Count(diagnostics.String(), tc.cause.Error()) != 1 {
				t.Errorf("failed usage writes = %d, diagnostics = %q", out.failures, diagnostics.String())
			}
		})
	}
}

func TestUnknownHelpTopicUsageOutputFailure(t *testing.T) {
	t.Parallel()

	cmd := newCommand(nil)
	cmd.SetArgs([]string{"help", "not-a-command"})
	out := &reportFaultWriter{match: "Usage:", fail: io.ErrClosedPipe}
	var diagnostics bytes.Buffer
	cmd.SetOut(out)
	cmd.SetErr(&diagnostics)
	if err := cmd.Execute(); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("unknown topic output error = %v", err)
	}
	if out.failures != 1 || !strings.Contains(out.String(), "Unknown help topic") ||
		strings.Count(diagnostics.String(), io.ErrClosedPipe.Error()) != 1 {
		t.Errorf("unexpected failures=%d output=%q diagnostics=%q", out.failures, out.String(), diagnostics.String())
	}
}

func TestGeneratedHelpWithUnavailableDiagnosticOutput(t *testing.T) {
	t.Parallel()

	cmd := newCommand(nil)
	cmd.SetArgs([]string{"--help"})
	out := &reportFaultWriter{fail: io.ErrClosedPipe}
	diagnostics := &reportFaultWriter{}
	cmd.SetOut(out)
	cmd.SetErr(diagnostics)
	err := cmd.Execute()
	if !errors.Is(err, io.ErrClosedPipe) || !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("help and diagnostic causes not both retained: %v", err)
	}
	if out.failures != 1 || diagnostics.failures != 1 {
		t.Errorf("failed writes: help=%d diagnostics=%d", out.failures, diagnostics.failures)
	}
}

func TestCompletionOutputFailure(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args []string
	}{
		{name: "bash", args: []string{"completion", "bash"}},
		{name: "zsh", args: []string{"completion", "zsh"}},
		{name: "fish", args: []string{"completion", "fish"}},
		{name: "powershell", args: []string{"completion", "powershell"}},
		{name: "query with descriptions", args: []string{"__complete", ""}},
		{name: "query without descriptions", args: []string{"__completeNoDesc", ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, fault := range []struct {
				name  string
				write error
				want  error
			}{
				{name: "write error", write: io.ErrClosedPipe, want: io.ErrClosedPipe},
				{name: "short write", want: io.ErrShortWrite},
			} {
				t.Run(fault.name, func(t *testing.T) {
					cmd := newCommand(nil)
					cmd.SetArgs(tc.args)
					out := &reportFaultWriter{fail: fault.write}
					var diagnostics bytes.Buffer
					cmd.SetOut(out)
					cmd.SetErr(&diagnostics)
					if err := cmd.Execute(); !errors.Is(err, fault.want) {
						t.Errorf("completion error = %v, want %v", err, fault.want)
					}
					if out.failures != 1 || strings.Count(diagnostics.String(), fault.want.Error()) != 1 ||
						strings.Contains(diagnostics.String(), "Usage:") || strings.Contains(out.String(), "Usage:") {
						t.Errorf("failed writes = %d, diagnostics = %q", out.failures, diagnostics.String())
					}
				})
			}
		})
	}
}

func TestCompletionDirectiveWriteFailure(t *testing.T) {
	t.Parallel()

	cmd := newCommand(nil)
	cmd.SetArgs([]string{"__complete", ""})
	out := &reportFaultWriter{match: ":4\n", fail: io.ErrClosedPipe}
	cmd.SetOut(out)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("completion directive error = %v", err)
	}
	if out.failures != 1 || !strings.Contains(out.String(), "compare") {
		t.Errorf("expected candidates before one failing directive write, got %q with %d failures", out.String(), out.failures)
	}
}
