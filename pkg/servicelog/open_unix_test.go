//go:build !windows

package servicelog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func TestReadOnlyRejectsLinksAndMissingDoesNotCreate(t *testing.T) {
	dir := testDir(t)
	path := filepath.Join(dir, "adbind.jsonl")
	missing := filepath.Join(dir, "absent", "adbind.jsonl")
	emit := func(logging.Event) error { t.Error("unexpected output"); return nil }
	if err := Query(context.Background(), Source{Kind: "file", Path: missing}, Options{Lines: 1}, emit); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created a directory")
	}
	target := filepath.Join(dir, "target")
	writeEvents(t, target, false, testEvent("secret"))
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 1}, emit); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, path); err != nil {
		t.Fatal(err)
	}
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 1}, emit); !errors.Is(err, ErrUnsafe) {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link-dir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := Query(context.Background(), Source{Kind: "file", Path: filepath.Join(linkDir, "adbind.jsonl")}, Options{Lines: 1}, emit); err == nil {
		t.Fatal("ancestor symlink accepted")
	}
	if os.Geteuid() != 0 {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		writeEvents(t, path, false, testEvent("private"))
		if err := os.Chmod(path, 0o000); err != nil {
			t.Fatal(err)
		}
		if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 1}, emit); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("access denial was not explicit: %v", err)
		}
	}
	if err := Query(context.Background(), Source{Kind: "eventlog"}, Options{Lines: 1}, emit); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}
