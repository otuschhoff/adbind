//go:build !windows

package logging

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateRecordLimits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	for range RecordMaxFiles + 3 {
		record, err := NewPrivateRecord(dir, "test")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := record.Write(bytes.Repeat([]byte{'x'}, RecordMaxBytes)); err != nil {
			t.Fatal(err)
		}
		if _, err := record.Write([]byte("overflow")); err == nil {
			t.Fatal("record exceeded size limit")
		}
		if closeErr := record.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != RecordMaxFiles {
		t.Fatalf("retention: %d entries, %v", len(entries), err)
	}
	for _, entry := range entries {
		info, infoErr := entry.Info()
		if infoErr != nil || info.Mode().Perm() != 0o600 || info.Size() > RecordMaxBytes {
			t.Fatalf("unsafe record: %v, %v", info, infoErr)
		}
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("unsafe directory: %v, %v", info, err)
	}
}

func TestPrivateRecordRejectsUnsafeDirectory(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeLoggingFixture(t, root) })
	if err := root.Chmod(".", 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPrivateRecord(dir, "test"); err == nil {
		t.Fatal("public directory accepted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPrivateRecord(link, "test"); err == nil {
		t.Fatal("symlink directory accepted")
	}
}

func TestPrivateRecordBoundsActiveFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	for range RecordMaxFiles {
		record, err := NewPrivateRecord(dir, "test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := record.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	if _, err := NewPrivateRecord(dir, "test"); err == nil {
		t.Fatal("active recording cap bypassed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewPrivateRecord(dir, "test"); err == nil {
		t.Fatal("external unlink bypassed active recording cap")
	}
}
