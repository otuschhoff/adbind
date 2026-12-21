package stracedecode

import (
	"errors"
	"fmt"
	"io"

	"github.com/fatih/color"
)

// reportOutput stops writing after the first failure. Renderers can emit
// multiple fields without losing the underlying write error.
type reportOutput struct {
	out           io.Writer
	err           error
	dumpPacketHex bool
}

func (r *reportOutput) joinError(operationErr error) error {
	if operationErr == nil {
		return r.err
	}
	if r.err == nil {
		return operationErr
	}
	return errors.Join(operationErr, r.err)
}

func (r *reportOutput) print(text string) {
	if r == nil || r.err != nil {
		return
	}
	if r.out == nil {
		r.err = errors.New("write decoder report: output writer is nil")
		return
	}
	if _, err := writeFullString(r.out, text); err != nil {
		r.err = fmt.Errorf("write decoder report: %w", err)
	}
}

func (r *reportOutput) Write(p []byte) (int, error) {
	if r == nil {
		return 0, errors.New("write decoder report: report output is nil")
	}
	if r.err != nil {
		return 0, r.err
	}
	n, err := writeFull(r.out, p)
	if err != nil {
		r.err = fmt.Errorf("write decoder report: %w", err)
	}
	return n, r.err
}

func writeFull(out io.Writer, p []byte) (int, error) {
	if out == nil {
		return 0, errors.New("output writer is nil")
	}
	n, err := out.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

func writeFullString(out io.Writer, s string) (int, error) {
	if out == nil {
		return 0, errors.New("output writer is nil")
	}
	n, err := io.WriteString(out, s)
	if err == nil && n != len(s) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (r *reportOutput) printf(format string, args ...any) {
	if r.err == nil {
		r.print(fmt.Sprintf(format, args...))
	}
}

func (r *reportOutput) println(text string) {
	r.print(text + "\n")
}

func (r *reportOutput) printStyled(style *color.Color, text string) {
	style.SetWriter(r)
	r.print(text)
	style.UnsetWriter(r)
}
