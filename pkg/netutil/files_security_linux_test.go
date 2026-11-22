//go:build linux

package netutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestControlledInputsRequireOwnedRealPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "configuration")
	if err := os.WriteFile(path, []byte("bounded fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o600, 0o600} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		body, err := ReadControlledFile(path, 1024)
		if err != nil || string(body) != "bounded fixture" {
			t.Fatal("owned config input rejected", mode, err)
		}
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadControlledFile(path, 1024); err == nil {
		t.Fatal("world-readable configuration accepted")
	}
	if _, err := ReadTrustedFile(path, 1024); err != nil {
		t.Fatal("public trust input rejected", err)
	}
	link := filepath.Join(root, "redirect")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrustedFile(link, 1024); err == nil {
		t.Fatal("symlink input accepted")
	}
	directoryLink := filepath.Join(root, "directory-link")
	if err := os.Symlink(root, directoryLink); err != nil {
		t.Fatal(err)
	}
	if err := ValidateOwnedParents(filepath.Join(directoryLink, "configuration")); err == nil {
		t.Fatal("redirected directory accepted")
	}
	hardLink := filepath.Join(root, "hard-link")
	if err := os.Link(path, hardLink); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrustedFile(hardLink, 1024); err == nil {
		t.Fatal("multiply linked input accepted")
	}
}

func TestOwnedParentsRejectWritableDirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, "unsafe")
	if err := os.Mkdir(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := ValidateOwnedParents(filepath.Join(directory, "input")); err == nil {
		t.Fatal("writable ancestor accepted")
	}
}
