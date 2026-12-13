//go:build windows

package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

const (
	consoleInputPath           = "CONIN$"
	consoleOutputPath          = "CONOUT$"
	consoleCRLF                = "\r\n"
	switchUsernameHint         = "Enter empty to change username"
	consoleCancelRetryInterval = 20 * time.Millisecond
)

type windowsTerminal struct {
	in  *os.File
	out *os.File
}

var (
	_ Terminal          = (*windowsTerminal)(nil)
	_ contextTerminal   = (*windowsTerminal)(nil)
	_ flushableTerminal = (*windowsTerminal)(nil)
)

func (t *windowsTerminal) requireCanonical() error { return nil }

func (t *windowsTerminal) flushInput() error {
	if err := windows.FlushConsoleInputBuffer(windows.Handle(t.in.Fd())); err != nil {
		return fmt.Errorf("flush windows console input: %w", err)
	}
	return nil
}

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	in, err := os.OpenFile(consoleInputPath, os.O_RDWR, 0)
	if err != nil {
		return nil, ErrNoTerminal
	}
	var mode uint32
	if modeErr := windows.GetConsoleMode(windows.Handle(in.Fd()), &mode); modeErr != nil {
		return nil, errors.Join(ErrNoTerminal, in.Close())
	}
	out, err := os.OpenFile(consoleOutputPath, os.O_WRONLY, 0)
	if err != nil {
		return nil, errors.Join(ErrNoTerminal, in.Close())
	}
	return &windowsTerminal{in: in, out: out}, nil
}

func (t *windowsTerminal) Read(p []byte) (int, error) {
	n, err := t.in.Read(p)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}
		return n, fmt.Errorf("read controlling terminal: %w", err)
	}
	return n, nil
}

func (t *windowsTerminal) Write(p []byte) (int, error) {
	n, err := t.out.Write(p)
	if err != nil {
		return n, fmt.Errorf("write controlling terminal: %w", err)
	}
	return n, nil
}

func (t *windowsTerminal) Close() error {
	var inErr, outErr error
	if t.in != nil {
		in := t.in
		t.in = nil
		inErr = in.Close()
	}
	if t.out != nil {
		out := t.out
		t.out = nil
		outErr = out.Close()
	}
	return errors.Join(inErr, outErr)
}

func (t *windowsTerminal) writeContext(ctx context.Context, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	n, err := t.out.Write(p)
	if err != nil {
		return fmt.Errorf("write controlling terminal: %w", err)
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

func (t *windowsTerminal) readLineContext(ctx context.Context) ([]byte, error) {
	return readConsoleLine(ctx, windows.Handle(t.in.Fd()))
}

func (t *windowsTerminal) ReadPassword(ctx context.Context) ([]byte, error) {
	return t.readPasswordWithLabel(ctx, "", nil)
}

func (t *windowsTerminal) readPasswordWithLabel(ctx context.Context, label string, onPrompt func()) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	inHandle := windows.Handle(t.in.Fd())
	var origMode uint32
	if err := windows.GetConsoleMode(inHandle, &origMode); err != nil {
		return nil, ErrNoTerminal
	}
	hiddenMode := (origMode | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT) &^ windows.ENABLE_ECHO_INPUT
	if err := windows.SetConsoleMode(inHandle, hiddenMode); err != nil {
		return nil, fmt.Errorf("disable console echo: %w", err)
	}

	var secret []byte
	var readErr error
	if label != "" {
		if err := t.writeContext(ctx, []byte(label)); err != nil {
			readErr = fmt.Errorf("write password prompt: %w", err)
		}
	}
	if readErr == nil {
		if onPrompt != nil {
			onPrompt()
		}
		secret, readErr = readConsoleLine(ctx, inHandle)
	}

	var restoreErr error
	if err := windows.SetConsoleMode(inHandle, origMode); err != nil {
		restoreErr = fmt.Errorf("restore console mode: %w", err)
	}
	if n, err := t.out.Write([]byte(consoleCRLF)); err != nil {
		restoreErr = errors.Join(restoreErr, fmt.Errorf("write controlling terminal: %w", err))
	} else if n != len(consoleCRLF) {
		restoreErr = errors.Join(restoreErr, io.ErrShortWrite)
	}

	finalErr := errors.Join(readErr, restoreErr)
	if finalErr != nil {
		clear(secret)
		return nil, finalErr
	}
	return secret, nil
}

type consoleReadResult struct {
	data []byte
	err  error
}

func readConsoleLine(ctx context.Context, handle windows.Handle) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	ch := make(chan consoleReadResult, 1)
	go func() {
		data, err := readConsoleUTF8Line(handle)
		ch <- consoleReadResult{data: data, err: err}
	}()

	select {
	case res := <-ch:
		return res.data, res.err
	case <-ctx.Done():
		cancelConsoleRead(handle, ch)
		return nil, ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
	}
}

func cancelConsoleRead(handle windows.Handle, ch <-chan consoleReadResult) {
	ticker := time.NewTicker(consoleCancelRetryInterval)
	defer ticker.Stop()
	_ = windows.CancelIoEx(handle, nil)
	for {
		select {
		case res := <-ch:
			clear(res.data)
			return
		case <-ticker.C:
			_ = windows.CancelIoEx(handle, nil)
		}
	}
}

func readConsoleUTF8Line(handle windows.Handle) ([]byte, error) {
	var raw [terminalLineLimit]uint16
	defer clear(raw[:])
	total := 0
	for {
		if total >= len(raw) {
			return nil, errLineLimitExceeded
		}
		var n uint32
		if err := windows.ReadConsole(handle, &raw[total], uint32(len(raw)-total), &n, nil); err != nil {
			return nil, fmt.Errorf("read controlling terminal: %w", err)
		}
		if n == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		end := total + int(n)
		for i := total; i < end; i++ {
			if raw[i] == '\n' || raw[i] == '\r' {
				return decodeUTF16Bytes(raw[:i]), nil
			}
		}
		total = end
	}
}

func decodeUTF16Bytes(units []uint16) []byte {
	if len(units) == 0 {
		return nil
	}
	runes := utf16.Decode(units)
	defer clear(runes)
	size := 0
	for _, r := range runes {
		size += utf8.RuneLen(r)
	}
	out := make([]byte, 0, size)
	var encoded [utf8.UTFMax]byte
	defer clear(encoded[:])
	for _, r := range runes {
		n := utf8.EncodeRune(encoded[:], r)
		out = append(out, encoded[:n]...)
	}
	return out
}
