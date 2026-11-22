package netutil

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestReadRegularFileLimitsAndCause(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const name = "input"
	const input = "example"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	for _, limit := range []int64{int64(len(input)), math.MaxInt64} {
		got, err := ReadRegularFile(path, limit)
		if err != nil || string(got) != input {
			t.Fatalf("ReadRegularFile at limit %d = %q, %v; want %q", limit, got, err, input)
		}
	}
	got, err := ReadRegularFile(path, int64(len(input))-1)
	if got != nil || err == nil {
		t.Fatalf("oversized read = %q, %v; want no bytes and an error", got, err)
	}
	_, err = ReadRegularFile(filepath.Join(dir, "missing"), 1024)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing input error = %v; want os.ErrNotExist", err)
	}
}
