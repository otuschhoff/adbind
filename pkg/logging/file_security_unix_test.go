//go:build !windows

package logging

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateLogRejectsSymlinkHardlinkAndBroadMode(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "mode"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if err := PrepareRecordDir(dir); err != nil {
				t.Fatal(err)
			}
			target, path := filepath.Join(dir, "target"), filepath.Join(dir, "adbind.jsonl")
			if err := os.WriteFile(target, []byte{}, 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(target, path)
			case "hardlink":
				err = os.Link(target, path)
			case "mode":
				err = os.WriteFile(path, []byte{}, 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if sink, err := OpenFileSink(FileOptions{Path: path}); err == nil {
				closeLoggingFixture(t, sink)
				t.Fatal("unsafe private file accepted")
			}
		})
	}
}
