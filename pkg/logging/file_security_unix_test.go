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
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeLoggingFixture(t, root) })
			const name = "adbind.jsonl"
			if writeErr := root.WriteFile("target", nil, 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
			switch kind {
			case "symlink":
				err = root.Symlink("target", name)
			case "hardlink":
				err = root.Link("target", name)
			case "mode":
				err = root.WriteFile(name, nil, 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if sink, err := OpenFileSink(FileOptions{Path: filepath.Join(dir, name)}); err == nil {
				closeLoggingFixture(t, sink)
				t.Fatal("unsafe private file accepted")
			}
		})
	}
}
