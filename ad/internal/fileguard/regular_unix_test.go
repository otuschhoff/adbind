//go:build !windows

package fileguard

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadRegularFileAllowsTrustSymlinksButRejectsFIFO(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(path, []byte("public trust"), 0o644); err != nil { // #nosec G306 -- Exercise a symlink to a public trust fixture.
		t.Fatal(err)
	}
	link := filepath.Join(dir, "root-link.pem")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadRegularFile(link, 1024); err != nil || string(got) != "public trust" {
		t.Fatalf("host CA symlink rejected: %q, %v", got, err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadRegularFile(fifo, 1024); err == nil || got != nil {
		t.Fatalf("FIFO accepted as regular input: %q, %v", got, err)
	}
}
