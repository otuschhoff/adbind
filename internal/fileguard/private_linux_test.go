package fileguard

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadPrivateFileRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if body, err := ReadPrivateFile(path, 100); err == nil || body != nil {
		t.Fatal("FIFO accepted", body, err)
	}
}
