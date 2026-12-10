//go:build linux

package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os/user"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	terminalLineLimit    = 4096
	hiddenLineBufferLen  = terminalLineLimit - 2
	terminalPollInterval = 50
	terminalCleanupWait  = 100 * time.Millisecond
	asciiEsc             = 0x1b
	asciiDEL             = 0x7f
)

func readTerminalPassword(ctx context.Context, req PasswordRequest) (string, []byte, error) {
	fd, err := openForegroundTTY()
	if err != nil {
		return "", nil, err
	}
	principal, password, err := passwordOnFD(ctx, fd, req)
	if closeErr := unix.Close(fd); closeErr != nil {
		clear(password)
		return "", nil, errors.Join(err, fmt.Errorf("close controlling terminal: %w", closeErr))
	}
	return principal, password, err
}

func passwordOnFD(ctx context.Context, fd int, req PasswordRequest) (string, []byte, error) {
	if err := writeNotices(ctx, fd, req); err != nil {
		return "", nil, err
	}
	username := resolveDefaultUsername(req)
	return promptPassword(ctx, fd, req, username)
}

func writeNotices(ctx context.Context, fd int, req PasswordRequest) error {
	if req.Attempt > 1 {
		notice := "Authentication failed; try again.\n"
		if req.MaxAttempts > 0 {
			notice = fmt.Sprintf("Authentication failed; try again (%d/%d).\n", req.Attempt, req.MaxAttempts)
		}
		if err := writeTerminal(ctx, fd, []byte(notice)); err != nil {
			return fmt.Errorf("write retry notice: %w", err)
		}
	}
	if !req.PersistTGT && req.Attempt <= 1 {
		if err := writeTerminal(ctx, fd, []byte("This sign-in will not save a Kerberos ticket.\n")); err != nil {
			return fmt.Errorf("write credential notice: %w", err)
		}
	}
	return nil
}

func resolveDefaultUsername(req PasswordRequest) string {
	if req.ExpectedPrincipal != "" {
		return ""
	}
	if req.DefaultUsername != "" {
		return req.DefaultUsername
	}
	if current, err := user.Current(); err == nil {
		return current.Username
	}
	return ""
}

func promptPassword(ctx context.Context, fd int, req PasswordRequest, username string) (string, []byte, error) {
	if req.ExpectedPrincipal != "" {
		return passwordForPrincipal(ctx, fd, req.ExpectedPrincipal, "Kerberos password for "+req.ExpectedPrincipal+": ")
	}
	domain := strings.TrimSpace(req.Domain)
	realm := "@" + strings.ToUpper(domain)
	if ValidUsername(username) {
		label := "Kerberos password for " + username + "@" + domain + " (Enter empty or Esc to change username): "
		password, err := readPassword(ctx, fd, label)
		if err != nil {
			clear(password)
			return "", nil, err
		}
		if len(password) != 0 {
			return username + realm, password, nil
		}
	}
	line, err := ask(ctx, fd, "Username (without domain): ")
	if err != nil {
		return "", nil, err
	}
	username = strings.TrimSpace(string(line))
	if !ValidUsername(username) {
		return "", nil, fmt.Errorf("%w: enter a username without the domain", ErrInvalidUsername)
	}
	return passwordForPrincipal(ctx, fd, username+realm, "Kerberos password for "+username+"@"+domain+": ")
}

func passwordForPrincipal(ctx context.Context, fd int, principal, label string) (string, []byte, error) {
	password, err := readPassword(ctx, fd, label)
	if err != nil {
		clear(password)
		return "", nil, err
	}
	if len(password) == 0 {
		return "", nil, ErrEmptyPassword
	}
	return principal, password, nil
}

func openForegroundTTY() (int, error) {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrNoTerminal
	}
	foreground, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil || foreground != unix.Getpgrp() {
		return -1, errors.Join(ErrNoTerminal, unix.Close(fd))
	}
	return fd, nil
}

func readPassword(ctx context.Context, fd int, label string) ([]byte, error) {
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, ErrNoTerminal
	}
	hidden := *original
	// Noncanonical input delivers Esc immediately; keep signals for Ctrl+C.
	hidden.Lflag = (hidden.Lflag | unix.ISIG) &^ (unix.ICANON | unix.ECHO | unix.ECHONL | unix.IEXTEN)
	hidden.Cc[unix.VQUIT], hidden.Cc[unix.VSUSP] = 0, 0
	hidden.Cc[unix.VMIN], hidden.Cc[unix.VTIME] = 1, 0
	if err := setAndFlushTerminal(fd, &hidden); err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}

	var secret []byte
	var readErr error
	if err := writeTerminal(ctx, fd, []byte(label)); err != nil {
		readErr = err
	} else {
		secret, readErr = readHiddenInput(ctx, fd, original.Cc[:])
	}

	restoreErr := restoreTerminal(ctx, fd, original)
	finalErr := errors.Join(readErr, restoreErr)
	if finalErr != nil {
		clear(secret)
		return nil, finalErr
	}
	return secret, nil
}

func restoreTerminal(ctx context.Context, fd int, original *unix.Termios) error {
	var restoreErr error
	if err := setAndFlushTerminal(fd, original); err != nil {
		restoreErr = fmt.Errorf("restore terminal settings: %w", err)
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), terminalCleanupWait)
	defer cancel()
	if err := writeTerminal(cleanup, fd, []byte("\n")); err != nil {
		restoreErr = errors.Join(restoreErr, err)
	}
	return restoreErr
}

func setAndFlushTerminal(fd int, state *unix.Termios) error {
	for {
		err := unix.IoctlSetTermios(fd, unix.TCSETSF, state)
		if !errors.Is(err, unix.EINTR) {
			return err //nolint:wrapcheck // Wrapped by caller with terminal context.
		}
	}
}

func readHiddenInput(ctx context.Context, fd int, cc []uint8) ([]byte, error) {
	var line [hiddenLineBufferLen]byte
	var key [1]byte
	defer clear(line[:])
	defer clear(key[:])
	length := 0
	for {
		b, err := readTerminalByte(ctx, fd, key[:])
		if err != nil {
			return nil, err
		}
		done, esc, err := applyHiddenByte(b, cc, line[:], &length)
		if err != nil {
			return nil, err
		}
		if esc {
			return nil, nil
		}
		if done {
			return append([]byte(nil), line[:length]...), nil
		}
	}
}

func readTerminalByte(ctx context.Context, fd int, key []byte) (byte, error) {
	for {
		if err := waitTerminal(ctx, fd, unix.POLLIN); err != nil {
			return 0, err
		}
		n, err := unix.Read(fd, key)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("read controlling terminal: %w", err)
		}
		if n == 0 {
			return 0, io.ErrUnexpectedEOF
		}
		return key[0], nil
	}
}

func applyHiddenByte(b byte, cc []uint8, line []byte, length *int) (bool, bool, error) {
	switch {
	case b == '\n' || b == '\r':
		return true, false, nil
	case b == asciiEsc:
		return false, true, nil
	case cc[unix.VEOF] != 0 && b == cc[unix.VEOF]:
		return false, false, io.ErrUnexpectedEOF
	case cc[unix.VKILL] != 0 && b == cc[unix.VKILL]:
		clear(line[:*length])
		*length = 0
		return false, false, nil
	case b == '\b' || b == asciiDEL || (cc[unix.VERASE] != 0 && b == cc[unix.VERASE]):
		if *length > 0 {
			_, size := utf8.DecodeLastRune(line[:*length])
			clear(line[*length-size : *length])
			*length -= size
		}
		return false, false, nil
	default:
		if *length == len(line) {
			return false, false, errors.New("input exceeds the terminal line limit")
		}
		line[*length] = b
		*length++
		return false, false, nil
	}
}

func ask(ctx context.Context, fd int, label string) ([]byte, error) {
	if err := writeTerminal(ctx, fd, []byte(label)); err != nil {
		return nil, fmt.Errorf("write terminal prompt: %w", err)
	}
	return readLine(ctx, fd)
}

func readLine(ctx context.Context, fd int) ([]byte, error) {
	var line [terminalLineLimit]byte
	defer clear(line[:])
	for {
		if err := waitTerminal(ctx, fd, unix.POLLIN); err != nil {
			return nil, err
		}
		n, err := unix.Read(fd, line[:])
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read controlling terminal: %w", err)
		}
		if n == 0 || line[n-1] != '\n' {
			return nil, io.ErrUnexpectedEOF
		}
		if n == len(line) {
			return nil, errors.New("input exceeds the terminal line limit")
		}
		return append([]byte(nil), line[:n-1]...), nil
	}
}

func writeTerminal(ctx context.Context, fd int, data []byte) error {
	for len(data) != 0 {
		if err := waitTerminal(ctx, fd, unix.POLLOUT); err != nil {
			return err
		}
		n, err := unix.Write(fd, data)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("write controlling terminal: %w", err)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func waitTerminal(ctx context.Context, fd int, events int16) error {
	if fd < 0 || fd > math.MaxInt32 {
		return unix.EBADF
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: events}}
	for {
		if err := ctx.Err(); err != nil {
			return err //nolint:wrapcheck // Preserve caller context cancellation.
		}
		ready, err := unix.Poll(poll, terminalPollInterval)
		if errors.Is(err, unix.EINTR) || (ready == 0 && err == nil) {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll controlling terminal: %w", err)
		}
		if poll[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			return io.ErrUnexpectedEOF
		}
		return ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
	}
}
