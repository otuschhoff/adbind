package join

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRecoveryOpensRejectRedirectedAncestors(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.MkdirAll(filepath.Join(target, "child"), 0o700); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := syncJoinDirectory(filepath.Join(link, "child")); !errors.Is(err, unix.ENOTDIR) {
		t.Fatalf("sync redirected directory = %v, want ENOTDIR", err)
	}
	const lockName = "recovery.lock"
	if f, err := lockJoinArtifact(filepath.Join(link, "child", lockName)); !errors.Is(err, unix.ENOTDIR) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("open redirected lock = %v, want ENOTDIR", err)
	}
	if _, err := os.Stat(filepath.Join(target, "child", lockName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("redirected lock changed its target: %v", err)
	}
}

func TestRecoveryLockRejectsWritableStickyParent(t *testing.T) {
	t.Parallel()
	parent := filepath.Join(t.TempDir(), "sticky")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "recovery.lock")
	if f, err := lockJoinArtifact(path); err == nil {
		_ = f.Close()
		t.Fatal("opened a lock in a writable sticky directory")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected lock was created: %v", err)
	}
}
