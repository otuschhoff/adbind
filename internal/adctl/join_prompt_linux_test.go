//go:build linux

package adctl

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func joinTerminalFixture(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := master.Close(); closeErr != nil {
			t.Errorf("close PTY master: %v", closeErr)
		}
	})
	if ioctlSetPointerIntErr := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); ioctlSetPointerIntErr != nil {
		t.Fatal(ioctlSetPointerIntErr)
	}
	number, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := slave.Close(); closeErr != nil {
			t.Errorf("close PTY slave: %v", closeErr)
		}
	})
	return master, slave
}

func TestLinuxJoinNativeTerminalDoesNotReadAhead(t *testing.T) {
	master, slave := joinTerminalFixture(t)
	if _, err := master.Write([]byte("alt\nadmin\n")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"alt", "admin"} {
		got, err := readJoinInputLine(t.Context(), slave)
		if err != nil || got != want {
			t.Fatal("line prompt consumed later prompt input", got, err)
		}
	}
}

func TestLinuxJoinNativePasswordBytesNoEchoAndRestore(t *testing.T) {
	master, slave := joinTerminalFixture(t)
	before, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		value string
		err   error
	}
	done := make(chan result, 1)
	go func() {
		value, readJoinPasswordErr := readJoinPassword(t.Context(), slave)
		done <- result{value, readJoinPasswordErr}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		state, ioctlGetTermiosErr := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
		if ioctlGetTermiosErr != nil {
			t.Fatal(ioctlGetTermiosErr)
		}
		if state.Lflag&unix.ECHO == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("secure prompt did not disable echo")
		}
		time.Sleep(time.Millisecond)
	}
	password := " \tfixture secret \t "
	if _, masterWriteErr := master.Write([]byte(password + "\r")); masterWriteErr != nil {
		t.Fatal(masterWriteErr)
	}
	selected := <-done
	if selected.err != nil || selected.value != password {
		t.Fatal("secure prompt changed password bytes", selected.err)
	}
	after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil || before.Lflag != after.Lflag || before.Iflag != after.Iflag || before.Oflag != after.Oflag {
		t.Fatal("secure prompt failed to restore terminal state", err)
	}
	pollDeadline := time.Now().Add(50 * time.Millisecond)
	masterFD := master.Fd()
	if masterFD > math.MaxInt32 {
		t.Fatalf("master fd exceeds poll range: %d", masterFD)
		return
	}
	for {
		timeout := max(0, int(time.Until(pollDeadline).Milliseconds()))
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(masterFD), Events: unix.POLLIN}}, timeout)
		if errors.Is(err, unix.EINTR) && time.Now().Before(pollDeadline) {
			continue
		}
		if err != nil || n != 0 {
			t.Fatal("password bytes were echoed to the terminal", n, err)
		}
		if !time.Now().Before(pollDeadline) {
			break
		}
	}
}

func TestLinuxJoinNativePromptCancellationEOFAndNonTTY(t *testing.T) {
	for _, password := range []bool{false, true} {
		t.Run(fmt.Sprint(password), func(t *testing.T) {
			_, slave := joinTerminalFixture(t)
			before, err := term.GetState(int(slave.Fd()))
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				var readJoinPasswordErr error
				if password {
					_, readJoinPasswordErr = readJoinPassword(ctx, slave)
				} else {
					_, readJoinPasswordErr = readJoinInputLine(ctx, slave)
				}
				done <- readJoinPasswordErr
			}()
			cancel()
			select {
			case doneErr := <-done:
				if !errors.Is(doneErr, context.Canceled) {
					t.Fatal("pending native prompt did not honor cancellation", doneErr)
				}
			case <-time.After(250 * time.Millisecond):
				t.Fatal("native prompt cancellation leaked a blocked reader")
			}
			after, err := term.GetState(int(slave.Fd()))
			if err != nil || *before != *after {
				t.Fatal("canceled prompt changed terminal state", err)
			}
		})
	}
	master, slave := joinTerminalFixture(t)
	if _, err := master.Write([]byte{4}); err != nil {
		t.Fatal(err)
	}
	if _, err := readJoinInputLine(t.Context(), slave); err == nil {
		t.Fatal("terminal EOF was ignored")
	}
	if _, err := readJoinPassword(t.Context(), strings.NewReader("secret\n")); err == nil {
		t.Fatal("non-terminal secret source was accepted")
	}
}

func TestLinuxJoinRulesRefuseRedirectedAndBlockingInputs(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "rules")
	if err := os.WriteFile(target, []byte("long:short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "redirected")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(root, "pipe")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, pipe, root} {
		start := time.Now()
		if _, err := loadComputerNameShortRules(path); err == nil || time.Since(start) > 250*time.Millisecond {
			t.Fatal("redirected/nonregular rule input accepted or blocked", err)
		}
	}
}
