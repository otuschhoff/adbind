// Package diagoutput owns checked diagnostic output and its cancellation boundary.
package diagoutput

import (
	"context"
	"errors"
	"fmt"
	"io"
)

type reportError struct{ err error }

type diagnosticPipe interface {
	io.WriteCloser
	writeAvailable(string) error
}

var errUnsupportedPipe = errors.New("not a supported diagnostic pipe")

func (e *reportError) Error() string { return e.err.Error() }
func (e *reportError) Unwrap() error { return e.err }

// WriteReport writes the report once. Only supported native pipes can be
// interrupted in flight; other writers remain synchronous and caller-owned.
func WriteReport(ctx context.Context, out io.Writer, text string) error {
	if err := write(ctx, out, text); err != nil {
		return &reportError{err: err}
	}
	return nil
}

// PrintError makes one best-effort attempt to report an already-failed command.
// On supported pipes, an ordinary error can be interrupted in flight. If
// already canceled, it uses only immediately available pipe space. A failed
// report does not get a second write after cancellation.
func PrintError(ctx context.Context, stderr io.Writer, err error) {
	if err == nil || stderr == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, outputFailed := errors.AsType[*reportError](err); outputFailed {
		_ = write(ctx, stderr, err.Error()+"\n") // Exit status carries the failure.
		return
	}
	_ = printOrdinaryError(ctx, stderr, err)
}

func printOrdinaryError(ctx context.Context, stderr io.Writer, failure error) error {
	pipe, err := openPipe(stderr)
	if errors.Is(err, errUnsupportedPipe) {
		if _, writeErr := fmt.Fprintln(stderr, failure); writeErr != nil {
			return fmt.Errorf("print diagnostic error: %w", writeErr)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if pipe == nil {
		return errors.New("missing diagnostic pipe handle")
	}
	text := fmt.Sprintln(failure)
	if ctx.Err() != nil {
		// Preserve signal diagnostics when space is available without waiting
		// for a reader. Never retry a partial write on either descriptor.
		return errors.Join(pipe.writeAvailable(text), pipe.Close())
	}
	return writePipe(ctx, pipe, text)
}

func write(ctx context.Context, out io.Writer, text string) error {
	if out == nil {
		return errors.New("missing diagnostic output writer")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := contextError(ctx); err != nil {
		return err
	}
	pipe, err := openPipe(out)
	if pipe != nil {
		return writePipe(ctx, pipe, text)
	}
	if err == nil {
		return errors.New("missing diagnostic pipe handle")
	}
	if !errors.Is(err, errUnsupportedPipe) {
		return errors.Join(err, contextError(ctx))
	}
	if err := contextError(ctx); err != nil {
		return err
	}
	return errors.Join(writeString(out, text), contextError(ctx))
}

func writePipe(ctx context.Context, pipe io.WriteCloser, text string) error {
	closed := make(chan struct{})
	var closeErr error
	stop := context.AfterFunc(ctx, func() {
		closeErr = pipe.Close()
		close(closed)
	})
	var writeErr error
	if ctx.Err() == nil {
		writeErr = writeString(pipe, text)
	}
	if stop() {
		closeErr = pipe.Close()
	} else {
		<-closed
	}
	return errors.Join(writeErr, closeErr, contextError(ctx))
}

func writeString(out io.Writer, text string) error {
	n, err := io.WriteString(out, text)
	if err != nil {
		return fmt.Errorf("write diagnostic output: %w", err)
	}
	if n != len(text) {
		return io.ErrShortWrite
	}
	return nil
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	err := ctx.Err()
	if err == nil {
		return nil
	}
	cause := context.Cause(ctx)
	if errors.Is(cause, err) {
		return fmt.Errorf("diagnostic output canceled: %w", cause)
	}
	return errors.Join(err, cause)
}
