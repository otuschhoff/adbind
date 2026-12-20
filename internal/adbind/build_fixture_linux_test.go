//go:build linux

package adbind

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxDaemonBuildCopiesRemainIndependentlyOwned(t *testing.T) {
	first, second := buildLinuxDaemon(t), buildLinuxDaemon(t)
	before, err := os.Stat(first)
	if err != nil {
		t.Fatal(err)
	}
	other, err := os.Stat(second)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, other) || first == second || before.Size() != other.Size() || before.Size() == 0 ||
		before.Mode().Perm() != 0o700 || other.Mode().Perm() != 0o700 {
		t.Fatal("daemon fixtures share an inode, contents or invalid mode")
	}
	root := openLinuxFixtureRoot(t, filepath.Dir(first))
	if writeFileErr := root.WriteFile(filepath.Base(first), []byte("modified-only-this-test-copy"), 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	third := buildLinuxDaemon(t)
	after, err := os.Stat(third)
	if err != nil {
		t.Fatal(err)
	}
	unchanged, err := os.Stat(second)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() || unchanged.Size() != before.Size() || os.SameFile(after, other) {
		t.Fatal("mutating a fixture changed the immutable build or another owner")
	}
}
