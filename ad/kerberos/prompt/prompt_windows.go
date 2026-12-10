//go:build windows

package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

type windowsTerminal struct {
	in  *os.File
	out *os.File
}

var (
	_ Terminal        = (*windowsTerminal)(nil)
	_ contextTerminal = (*windowsTerminal)(nil)
)

func openPlatformTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, ErrNoTerminal
	}
	var mode uint32
	if modeErr := windows.GetConsoleMode(windows.Handle(in.Fd()), &mode); modeErr != nil {
		_ = in.Close()
		return nil, ErrNoTerminal
	}
	out, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		_ = in.Close()
		return nil, ErrNoTerminal
	}
	return &windowsTerminal{in: in, out: out}, nil
}

func (t *windowsTerminal) Read(p []byte) (int, error) {
	n, err := t.in.Read(p)
	if err != nil {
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
		inErr = t.in.Close()
	}
	if t.out != nil {
		outErr = t.out.Close()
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

	secret, readErr := readConsoleLine(ctx, inHandle)

	var restoreErr error
	if err := windows.SetConsoleMode(inHandle, origMode); err != nil {
		restoreErr = fmt.Errorf("restore console mode: %w", err)
	}
	if n, err := t.out.Write([]byte("\r\n")); err != nil {
		restoreErr = errors.Join(restoreErr, fmt.Errorf("write controlling terminal: %w", err))
	} else if n != 2 {
		restoreErr = errors.Join(restoreErr, io.ErrShortWrite)
	}

	finalErr := errors.Join(readErr, restoreErr)
	if finalErr != nil {
		clear(secret)
		return nil, finalErr
	}
	return secret, nil
}

func readConsoleLine(ctx context.Context, handle windows.Handle) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	type readResult struct {
		data []byte
		err  error
	}
	ch := make(chan readResult, 1)
	go func() {
		data, err := readConsoleUTF8Line(handle)
		ch <- readResult{data: data, err: err}
	}()

	select {
	case res := <-ch:
		return res.data, res.err
	case <-ctx.Done():
		_ = windows.CancelIoEx(handle, nil)
		res := <-ch
		clear(res.data)
		return nil, ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
	}
}

func readConsoleUTF8Line(handle windows.Handle) ([]byte, error) {
	var raw [terminalLineLimit]uint16
	defer clear(raw[:])
	total := 0
	for {
		if total >= len(raw) {
			return nil, errors.New("input exceeds the terminal line limit")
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
	out := make([]byte, 0, len(runes)*utf8.UTFMax)
	var encoded [utf8.UTFMax]byte
	defer clear(encoded[:])
	for _, r := range runes {
		n := utf8.EncodeRune(encoded[:], r)
		out = append(out, encoded[:n]...)
	}
	return out
}
