//go:build windows

package prompt_test

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
)

func TestOpenTerminalDetachedProcessFailsClosed(t *testing.T) {
	t.Parallel()

	if os.Getenv("ADBIND_PROMPT_DETACHED_CHILD") == "1" {
		verifyDetachedProcessFailsClosed(t)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() err = %v", err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestOpenTerminalDetachedProcessFailsClosed$") //nolint:gosec // Self-reexec test binary with DETACHED_PROCESS.
	cmd.Env = append(os.Environ(), "ADBIND_PROMPT_DETACHED_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("detached child failed: %v\n%s", err, string(out))
	}
}

func verifyDetachedProcessFailsClosed(t *testing.T) {
	t.Helper()
	term, err := prompt.OpenTerminal()
	if !errors.Is(err, prompt.ErrNoTerminal) {
		if term != nil {
			_ = term.Close()
		}
		t.Fatalf("detached OpenTerminal() err = %v, want ErrNoTerminal", err)
	}
	if _, _, err := prompt.Password(t.Context(), prompt.PasswordRequest{
		Realm: "EXAMPLE.TEST",
	}); !errors.Is(err, prompt.ErrNoTerminal) {
		t.Fatalf("detached Password() err = %v, want ErrNoTerminal", err)
	}
}
