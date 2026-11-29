//go:build linux

package netutil

import (
	"os"
	"path/filepath"
	"testing"
)

func privateInputTestDir(t *testing.T) *os.Root {
	t.Helper()
	root := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func TestControlledInputsRequireOwnedRealPaths(t *testing.T) {
	dir := privateInputTestDir(t)
	const name = "configuration"
	path := filepath.Join(dir.Name(), name)
	if err := dir.WriteFile(name, []byte("bounded fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o600, 0o600} {
		if err := dir.Chmod(name, mode); err != nil {
			t.Fatal(err)
		}
		body, err := ReadControlledFile(path, 1024)
		if err != nil || string(body) != "bounded fixture" {
			t.Fatal("owned config input rejected", mode, err)
		}
	}
	if err := dir.Chmod(name, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadControlledFile(path, 1024); err == nil {
		t.Fatal("world-readable configuration accepted")
	}
	if _, err := ReadTrustedFile(path, 1024); err != nil {
		t.Fatal("public trust input rejected", err)
	}
	link := filepath.Join(dir.Name(), "redirect")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrustedFile(link, 1024); err == nil {
		t.Fatal("symlink input accepted")
	}
	if body, err := ReadRegularFile(link, 1024); err != nil || string(body) != "bounded fixture" {
		t.Fatal("regular input no longer follows a file symlink", err)
	}
	directoryLink := filepath.Join(dir.Name(), "directory-link")
	if err := os.Symlink(dir.Name(), directoryLink); err != nil {
		t.Fatal(err)
	}
	if err := ValidateOwnedParents(filepath.Join(directoryLink, "configuration")); err == nil {
		t.Fatal("redirected directory accepted")
	}
	hardLink := filepath.Join(dir.Name(), "hard-link")
	if err := os.Link(path, hardLink); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrustedFile(hardLink, 1024); err == nil {
		t.Fatal("multiply linked input accepted")
	}
}

func TestOwnedParentsRejectWritableDirectories(t *testing.T) {
	dir := privateInputTestDir(t)
	const name = "unsafe"
	if err := dir.Mkdir(name, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := dir.Chmod(name, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := ValidateOwnedParents(filepath.Join(dir.Name(), name, "input")); err == nil {
		t.Fatal("writable ancestor accepted")
	}
}
