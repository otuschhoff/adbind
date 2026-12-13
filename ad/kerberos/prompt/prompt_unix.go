//go:build linux || darwin

package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	controllingTTYPath     = "/dev/tty"
	switchUsernameHint     = "Enter empty or Esc to change username"
	crlfLen                = 2
	hiddenLineBufferLen    = terminalLineLimit - crlfLen
	terminalPollIntervalMs = 50
	terminalCleanupWait    = 100 * time.Millisecond
	asciiEsc               = 0x1b
	asciiDEL               = 0x7f
)

type unixTerminal struct {
	fd int
}

var (
	_ Terminal          = (*unixTerminal)(nil)
	_ contextTerminal   = (*unixTerminal)(nil)
	_ flushableTerminal = (*unixTerminal)(nil)
)

func (t *unixTerminal) requireCanonical() error {
	state, err := unix.IoctlGetTermios(t.fd, termiosGetReq)
	if err != nil || state.Lflag&unix.ICANON == 0 {
		return ErrNoTerminal
	}
	return nil
}

func (t *unixTerminal) flushInput() error {
	return flushUnixInput(t.fd)
}

func openUnixTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	fd, err := unix.Open(controllingTTYPath, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrNoTerminal
	}
	foreground, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil || foreground != unix.Getpgrp() {
		return nil, errors.Join(ErrNoTerminal, unix.Close(fd))
	}
	if _, err := unix.IoctlGetTermios(fd, termiosGetReq); err != nil {
		return nil, errors.Join(ErrNoTerminal, unix.Close(fd))
	}
	return &unixTerminal{fd: fd}, nil
}

func (t *unixTerminal) Read(p []byte) (int, error) {
	n, err := readFDOnce(context.Background(), t.fd, p)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func (t *unixTerminal) Write(p []byte) (int, error) {
	if err := writeTerminal(context.Background(), t.fd, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *unixTerminal) Close() error {
	if t.fd < 0 {
		return nil
	}
	fd := t.fd
	t.fd = -1
	if err := unix.Close(fd); err != nil {
		return fmt.Errorf("close controlling terminal: %w", err)
	}
	return nil
}

func (t *unixTerminal) writeContext(ctx context.Context, p []byte) error {
	return writeTerminal(ctx, t.fd, p)
}

func (t *unixTerminal) readLineContext(ctx context.Context) ([]byte, error) {
	return readLineFD(ctx, t.fd)
}

func (t *unixTerminal) ReadPassword(ctx context.Context) ([]byte, error) {
	return t.readPasswordWithLabel(ctx, "", nil)
}

func (t *unixTerminal) readPasswordWithLabel(ctx context.Context, label string, onPrompt func()) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	original, err := unix.IoctlGetTermios(t.fd, termiosGetReq)
	if err != nil {
		return nil, ErrNoTerminal
	}
	hidden := *original
	// Noncanonical input delivers Esc immediately; keep signals for Ctrl+C.
	hidden.Lflag = (hidden.Lflag | unix.ISIG) &^ (unix.ICANON | unix.ECHO | unix.ECHONL | unix.IEXTEN)
	hidden.Cc[unix.VQUIT], hidden.Cc[unix.VSUSP] = 0, 0
	hidden.Cc[unix.VMIN], hidden.Cc[unix.VTIME] = 1, 0
	if err := setTerminal(t.fd, termiosSetReq, &hidden); err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}

	var secret []byte
	var readErr error
	if label != "" {
		if err := writeTerminal(ctx, t.fd, []byte(label)); err != nil {
			readErr = fmt.Errorf("write password prompt: %w", err)
		}
	}
	if readErr == nil {
		if onPrompt != nil {
			onPrompt()
		}
		secret, readErr = readHiddenInput(ctx, t.fd, original.Cc[:])
	}
	restoreErr := restoreTerminal(ctx, t.fd, original)
	finalErr := errors.Join(readErr, restoreErr)
	if finalErr != nil {
		clear(secret)
		return nil, finalErr
	}
	return secret, nil
}

func restoreTerminal(ctx context.Context, fd int, original *unix.Termios) error {
	var restoreErr error
	if err := setTerminal(fd, termiosSetReq, original); err != nil {
		restoreErr = fmt.Errorf("restore terminal settings: %w", err)
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), terminalCleanupWait)
	defer cancel()
	if err := writeTerminal(cleanup, fd, []byte("\n")); err != nil {
		restoreErr = errors.Join(restoreErr, err)
	}
	return restoreErr
}

func setTerminal(fd int, req uint, state *unix.Termios) error {
	for {
		err := unix.IoctlSetTermios(fd, req, state)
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

func readFDOnce(ctx context.Context, fd int, buf []byte) (int, error) {
	for {
		if err := waitTerminal(ctx, fd, unix.POLLIN); err != nil {
			return 0, err
		}
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("read controlling terminal: %w", err)
		}
		return n, nil
	}
}

func readTerminalByte(ctx context.Context, fd int, key []byte) (byte, error) {
	n, err := readFDOnce(ctx, fd, key)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	return key[0], nil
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
			return false, false, errLineLimitExceeded
		}
		line[*length] = b
		*length++
		return false, false, nil
	}
}

func readLineFD(ctx context.Context, fd int) ([]byte, error) {
	var line [terminalLineLimit]byte
	defer clear(line[:])
	total := 0
	for {
		if total >= len(line) {
			return nil, errLineLimitExceeded
		}
		n, err := readFDOnce(ctx, fd, line[total:])
		if err != nil {
			return nil, err
		}
		if n == 0 {
			if total > 0 {
				return copyTrimmedLine(line[:total]), nil
			}
			return nil, io.ErrUnexpectedEOF
		}
		end := total + n
		for i := total; i < end; i++ {
			if line[i] == '\n' {
				return copyTrimmedLine(line[:i]), nil
			}
		}
		total = end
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
	var poll [1]unix.PollFd
	poll[0] = unix.PollFd{Fd: int32(fd), Events: events}
	for {
		if err := ctx.Err(); err != nil {
			return err //nolint:wrapcheck // Preserve caller context cancellation.
		}
		ready, err := unix.Poll(poll[:], terminalPollIntervalMs)
		if errors.Is(err, unix.EINTR) || (ready == 0 && err == nil) {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll controlling terminal: %w", err)
		}
		if pollReventsEOF(poll[0].Revents, events) {
			return io.ErrUnexpectedEOF
		}
		return ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
	}
}

func pollReventsEOF(revents, events int16) bool {
	if revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
		return true
	}
	return revents&unix.POLLHUP != 0 && revents&events == 0
}
