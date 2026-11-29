package winfixture

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalPath(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "fixture input.yaml")
	if err := LocalPath(path); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, path string }{
		{"relative", "fixture.exe"},
		{"UNC", `\\server\share\fixture.exe`},
		{"alternate stream", path + ":target"},
		{"traversal", root + `\..\fixture.exe`},
		{"quote", path + `"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := LocalPath(tt.path); err == nil {
				t.Fatalf("accepted %q", tt.path)
			}
		})
	}
}

func TestExecutableRejectsNonImage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "adbind.exe")
	if err := os.WriteFile(path, []byte("not a Windows executable"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Executable(path, "adbind"); err == nil {
		t.Fatal("accepted a non-PE fixture named adbind.exe")
	}
}
