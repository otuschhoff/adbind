// Package diagoutput owns checked diagnostic output and its cancellation boundary.
package diagoutput

import (
	"context"
	"errors"
	"fmt"
	"io"
)

type reportError struct{ err error }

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

// PrintError avoids a second potentially blocked write after report
// cancellation, even when stderr is an alias of the report's stdout pipe.
func PrintError(ctx context.Context, stderr io.Writer, err error) {
	if err == nil {
		return
	}
	if _, outputFailed := errors.AsType[*reportError](err); outputFailed {
		// Best effort: if an error message itself stalls on a supported pipe,
		// the same command signal cancels it. Never fall back to another write.
		_ = write(ctx, stderr, err.Error()+"\n") //nolint:errcheck // Exit status carries the failure.
		return
	}
	_, _ = fmt.Fprintln(stderr, err) //nolint:errcheck // Exit status carries the failure.
}

func write(ctx context.Context, out io.Writer, text string) error {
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
	if err == nil && n != len(text) {
		return io.ErrShortWrite
	}
	return err
}

func contextError(ctx context.Context) error {
	err := ctx.Err()
	cause := context.Cause(ctx)
	if errors.Is(cause, err) {
		return cause
	}
	return errors.Join(err, cause)
}
