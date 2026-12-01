//go:build !windows

package fileguard

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestReadPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(path, []byte("private fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	body, err := ReadPrivateFile(path, 15)
	if err != nil || string(body) != "private fixture" {
		t.Fatal("private bounded file rejected", string(body), err)
	}
	for _, limit := range []int64{-1, 0, 1, math.MaxInt64} {
		if body, err := ReadPrivateFile(path, limit); err == nil || body != nil {
			t.Fatal("invalid or exceeded limit accepted", limit, body, err)
		}
	}
	if err := os.Chmod(path, 0o640); err != nil { // #nosec G302 -- Deliberately non-private fixture.
		t.Fatal(err)
	}
	if body, err := ReadPrivateFile(path, 100); err == nil || body != nil {
		t.Fatal("non-private file accepted", body, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(path), "symlink")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if body, err := ReadPrivateFile(link, 100); err == nil || body != nil {
		t.Fatal("symlink accepted", body, err)
	}
	hardLink := filepath.Join(filepath.Dir(path), "hardlink")
	if err := os.Link(path, hardLink); err != nil {
		t.Fatal(err)
	}
	if body, err := ReadPrivateFile(path, 100); err == nil || body != nil {
		t.Fatal("multiply linked file accepted", body, err)
	}
	if body, err := ReadPrivateFile(filepath.Dir(path), 100); err == nil || body != nil {
		t.Fatal("directory accepted", body, err)
	}
}
