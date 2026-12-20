package stracedecode

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCaptureFileAdmission(t *testing.T) {
	t.Parallel()

	path := writeTraceText(t, strings.TrimSuffix(shortTrace, "\n"))
	args, packets, err := parseStrace(t.Context(), path)
	if err != nil || !slices.Equal(args, []string{"wbinfo", "--ping"}) ||
		len(packets) != 1 || packets[0].op != "write" || packets[0].line != 3 ||
		!slices.Equal(packets[0].data, []byte{1, 0, 255}) {
		t.Fatalf("regular capture: args=%q packets=%+v err=%v", args, packets, err)
	}

	dir := filepath.Dir(path)
	_, _, err = parseStrace(t.Context(), dir)
	var pathErr *os.PathError
	if !errors.Is(err, errNonRegularCapture) || !errors.As(err, &pathErr) || pathErr.Path != dir {
		t.Fatalf("directory error: %v", err)
	}

	missing := filepath.Join(dir, "missing")
	_, _, err = parseStrace(t.Context(), missing)
	if !errors.Is(err, os.ErrNotExist) || !errors.As(err, &pathErr) || pathErr.Path != missing {
		t.Fatalf("missing capture error: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	args, packets, err = parseStrace(ctx, dir)
	if !errors.Is(err, context.Canceled) || args != nil || packets != nil {
		t.Fatalf("canceled load: args=%q packets=%+v err=%v", args, packets, err)
	}
}
