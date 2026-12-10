//go:build linux

package prompt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openTestPTY(t *testing.T) (*os.File, int) {
	t.Helper()
	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("cannot open /dev/ptmx: %v", err)
	}
	master := os.NewFile(uintptr(masterFD), "/dev/ptmx")
	t.Cleanup(func() { _ = master.Close() })

	if unlockErr := unix.IoctlSetPointerInt(masterFD, unix.TIOCSPTLCK, 0); unlockErr != nil {
		t.Skipf("TIOCSPTLCK failed: %v", unlockErr)
	}
	ptsNum, err := unix.IoctlGetUint32(masterFD, unix.TIOCGPTN)
	if err != nil {
		t.Skipf("TIOCGPTN failed: %v", err)
	}
	ptsPath := fmt.Sprintf("/dev/pts/%d", ptsNum)
	slaveFD, err := unix.Open(ptsPath, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("cannot open %s: %v", ptsPath, err)
	}
	t.Cleanup(func() { _ = unix.Close(slaveFD) })
	return master, slaveFD
}

func waitForPromptOutput(t *testing.T, master *os.File, substr string) string {
	t.Helper()
	var buf bytes.Buffer
	tmp := make([]byte, 512)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_ = master.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := master.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			if strings.Contains(buf.String(), substr) {
				return buf.String()
			}
		}
		if err != nil && !os.IsTimeout(err) && !errors.Is(err, io.EOF) {
			break
		}
	}
	t.Fatalf("timed out waiting for %q in PTY output %q", substr, buf.String())
	return ""
}

func TestPasswordOnFDExpectedPrincipalAndEmptyPassword(t *testing.T) {
	t.Parallel()

	t.Run("expected principal returns password", func(t *testing.T) {
		t.Parallel()
		master, slaveFD := openTestPTY(t)
		type result struct {
			principal string
			password  []byte
			err       error
		}
		ch := make(chan result, 1)
		go func() {
			p, pw, err := PasswordWithTerminal(t.Context(), &unixTerminal{fd: slaveFD}, PasswordRequest{
				ExpectedPrincipal: "admin@EXAMPLE.TEST",
				PersistTGT:        true,
			})
			ch <- result{p, pw, err}
		}()

		out := waitForPromptOutput(t, master, "Kerberos password for admin@EXAMPLE.TEST: ")
		if strings.Contains(out, "will not save") {
			t.Fatalf("unexpected non-persistence notice when PersistTGT=true: %q", out)
		}
		if _, err := master.Write([]byte("s3cr3t\n")); err != nil {
			t.Fatal(err)
		}
		res := <-ch
		if res.err != nil || res.principal != "admin@EXAMPLE.TEST" || string(res.password) != "s3cr3t" {
			t.Fatalf("got (%q, %q, %v)", res.principal, string(res.password), res.err)
		}
	})

	t.Run("expected principal empty password fails", func(t *testing.T) {
		t.Parallel()
		master, slaveFD := openTestPTY(t)
		ch := make(chan error, 1)
		go func() {
			_, _, err := PasswordWithTerminal(t.Context(), &unixTerminal{fd: slaveFD}, PasswordRequest{
				ExpectedPrincipal: "admin@EXAMPLE.TEST",
				PersistTGT:        true,
			})
			ch <- err
		}()
		waitForPromptOutput(t, master, "Kerberos password for admin@EXAMPLE.TEST: ")
		if _, err := master.Write([]byte("\n")); err != nil {
			t.Fatal(err)
		}
		if err := <-ch; !errors.Is(err, ErrEmptyPassword) {
			t.Fatalf("empty password err = %v, want ErrEmptyPassword", err)
		}
	})
}

func TestPasswordOnFDUsernameSwitchBackspaceKillAndNotices(t *testing.T) {
	t.Parallel()

	t.Run("esc switches username and retry/non-persist notices shown", func(t *testing.T) {
		t.Parallel()
		master, slaveFD := openTestPTY(t)
		type result struct {
			principal string
			password  []byte
			err       error
		}
		ch := make(chan result, 1)
		go func() {
			p, pw, err := PasswordWithTerminal(t.Context(), &unixTerminal{fd: slaveFD}, PasswordRequest{
				Domain:          "example.test",
				DefaultUsername: "alice",
				PersistTGT:      false,
				Attempt:         1,
			})
			ch <- result{p, pw, err}
		}()

		out := waitForPromptOutput(t, master, "Kerberos password for alice@example.test (Enter empty or Esc to change username): ")
		if !strings.Contains(out, "This sign-in will not save a Kerberos ticket.") {
			t.Fatalf("missing non-persistence notice: %q", out)
		}
		// Press Esc to switch username immediately.
		if _, err := master.Write([]byte{asciiEsc}); err != nil {
			t.Fatal(err)
		}
		waitForPromptOutput(t, master, "Username: ")
		if _, err := master.Write([]byte("bob\n")); err != nil {
			t.Fatal(err)
		}
		waitForPromptOutput(t, master, "Kerberos password for bob@example.test: ")
		// Exercise kill (Ctrl+U = 0x15), UTF-8 char + backspace (0x7f), then valid password.
		if _, err := master.Write([]byte("wrong\x15päss\x7f\x7fok\n")); err != nil {
			t.Fatal(err)
		}
		res := <-ch
		if res.err != nil || res.principal != "bob@EXAMPLE.TEST" || string(res.password) != "päok" {
			t.Fatalf("got (%q, %q, %v), want (bob@EXAMPLE.TEST, päok, nil)", res.principal, string(res.password), res.err)
		}
	})

	t.Run("empty enter switches username and rejects invalid username", func(t *testing.T) {
		t.Parallel()
		master, slaveFD := openTestPTY(t)
		ch := make(chan error, 1)
		go func() {
			_, _, err := PasswordWithTerminal(t.Context(), &unixTerminal{fd: slaveFD}, PasswordRequest{
				Domain:          "example.test",
				DefaultUsername: "alice",
				PersistTGT:      true,
				Attempt:         2,
				MaxAttempts:     3,
			})
			ch <- err
		}()
		out := waitForPromptOutput(t, master, "Kerberos password for alice@example.test")
		if !strings.Contains(out, "Authentication failed; try again (2/3).") {
			t.Fatalf("missing retry notice: %q", out)
		}
		if _, err := master.Write([]byte("\n")); err != nil {
			t.Fatal(err)
		}
		waitForPromptOutput(t, master, "Username: ")
		if _, err := master.Write([]byte("bad@user\n")); err != nil {
			t.Fatal(err)
		}
		if err := <-ch; !errors.Is(err, ErrInvalidUsername) {
			t.Fatalf("invalid username err = %v, want ErrInvalidUsername", err)
		}
	})
}

func TestPasswordOnFDCancellationRestoresTermios(t *testing.T) {
	t.Parallel()

	master, slaveFD := openTestPTY(t)
	origState, err := unix.IoctlGetTermios(slaveFD, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	ch := make(chan error, 1)
	go func() {
		_, _, runErr := PasswordWithTerminal(ctx, &unixTerminal{fd: slaveFD}, PasswordRequest{
			ExpectedPrincipal: "alice@EXAMPLE.TEST",
			PersistTGT:        true,
		})
		ch <- runErr
	}()

	waitForPromptOutput(t, master, "Kerberos password for alice@EXAMPLE.TEST: ")
	cancel()

	select {
	case runErr := <-ch:
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("cancel err = %v, want context.Canceled", runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("passwordOnFD did not unblock after context cancellation")
	}

	restored, err := unix.IoctlGetTermios(slaveFD, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Lflag != origState.Lflag {
		t.Fatalf("Termios Lflag not restored: got 0x%x, want 0x%x", restored.Lflag, origState.Lflag)
	}
}
