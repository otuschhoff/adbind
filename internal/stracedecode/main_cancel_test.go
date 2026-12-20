package stracedecode

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
)

func TestCanceledTraceCommand(t *testing.T) {
	t.Parallel()

	path := writeTraceText(t, shortTrace)
	for _, args := range [][]string{
		{"show", "--file", path},
		{"compare", "--ref-file", path, "--file", path},
		{"live-test", "--file", path, "--socket", filepath.Join(t.TempDir(), "unused.sock")},
	} {
		t.Run(args[0], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var out bytes.Buffer
			cmd := newCommand(nil)
			cmd.SetArgs(args)
			cmd.SetOut(&out)
			cmd.SetErr(io.Discard)
			if err := cmd.ExecuteContext(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("want context cancellation, got %v", err)
			}
			if out.Len() != 0 {
				t.Fatalf("canceled load wrote %d report bytes", out.Len())
			}
		})
	}
}
