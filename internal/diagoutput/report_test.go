package diagoutput

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestPrintOrdinaryErrorOnSynchronousWriter(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	out := writerFunc(func(p []byte) (int, error) {
		calls++
		if string(p) != "diagnostic failed\n" {
			t.Errorf("stderr write = %q", p)
		}
		return len(p), nil
	})
	PrintError(ctx, out, errors.New("diagnostic failed"))
	if calls != 1 {
		t.Fatalf("stderr write count = %d, want 1", calls)
	}
}

func TestWriteReportCanceledBeforeAdmission(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("stop before reporting")
	cancel(cause)
	out := writerFunc(func([]byte) (int, error) {
		t.Fatal("canceled report attempted output")
		return 0, nil
	})
	err := WriteReport(ctx, out, "report")
	if !errors.Is(err, cause) || !errors.Is(err, context.Canceled) {
		t.Fatalf("report lost cancellation: %v", err)
	}
	PrintError(ctx, out, err)
}

func TestWriteReportPartialFailureIsNotReplayed(t *testing.T) {
	t.Parallel()
	failure := errors.New("write failed")
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("stop writing")
	var received bytes.Buffer
	out := writerFunc(func(p []byte) (int, error) {
		n, err := received.Write(p[:2])
		cancel(cause)
		return n, errors.Join(failure, err)
	})
	err := WriteReport(ctx, out, "report")
	if received.String() != "re" || !errors.Is(err, failure) || !errors.Is(err, cause) {
		t.Fatalf("partial output = %q, err = %v", &received, err)
	}
}

func TestWriteReportShortWrite(t *testing.T) {
	t.Parallel()
	out := writerFunc(func(p []byte) (int, error) { return len(p) - 1, nil })
	if err := WriteReport(t.Context(), out, "report"); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write = %v", err)
	}
}
