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
	var registry RecordRegistry
	for range RecordMaxFiles + 3 {
		record, err := registry.NewPrivateRecord(dir, "test")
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
	var registry RecordRegistry
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeLoggingFixture(t, root) })
	if err := root.Chmod(".", 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.NewPrivateRecord(dir, "test"); err == nil {
		t.Fatal("public directory accepted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.NewPrivateRecord(link, "test"); err == nil {
		t.Fatal("symlink directory accepted")
	}
}

func TestPrivateRecordBoundsActiveFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	var registry RecordRegistry
	for range RecordMaxFiles {
		record, err := registry.NewPrivateRecord(dir, "test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := record.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	if _, err := registry.NewPrivateRecord(dir, "test"); err == nil {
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
	if _, err := registry.NewPrivateRecord(dir, "test"); err == nil {
		t.Fatal("external unlink bypassed active recording cap")
	}
}

func TestPrivateRecordPrunesOnlyClosedFilesAndCountsUnlinkedFiles(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "private")
	var registry RecordRegistry
	open := func(prefix string) *PrivateRecord {
		t.Helper()
		record, err := registry.NewPrivateRecord(dir, prefix)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeLoggingFixture(t, record) })
		return record
	}

	protected := open("test")
	protectedPath := protected.file.Name()
	unlinked := open("test")
	if err := os.Remove(unlinked.file.Name()); err != nil {
		t.Fatal(err)
	}
	other := open("other")
	otherPath := other.file.Name()
	closeLoggingFixture(t, other)

	for range RecordMaxFiles + 2 {
		closeLoggingFixture(t, open("test"))
	}
	names, err := recordingNames(dir, "test")
	if err != nil || len(names) != RecordMaxFiles-1 {
		t.Fatalf("retention with an unlinked active file: %d files, error %v", len(names), err)
	}
	for _, path := range []string{protectedPath, otherPath} {
		if _, statErr := os.Stat(path); statErr != nil {
			t.Fatalf("unexpected prune of %q: %v", path, statErr)
		}
	}

	closeLoggingFixture(t, unlinked)
	closeLoggingFixture(t, open("test"))
	names, err = recordingNames(dir, "test")
	if err != nil || len(names) != RecordMaxFiles {
		t.Fatalf("retention after closing the unlinked file: %d files, error %v", len(names), err)
	}
}
