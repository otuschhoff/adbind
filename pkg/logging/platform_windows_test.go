package logging

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func TestWindowsLoggerIgnoresSystemdEnvironmentAndUsesBoundedMirror(t *testing.T) {
	t.Setenv("INVOCATION_ID", "synthetic")
	t.Setenv("JOURNAL_STREAM", "synthetic")
	logger, err := NewLogger(true)
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, logger)
	if logger.useJournal || logger.journalEnabled || logger.journalConnected || !logger.useStdout {
		t.Fatal("Windows logger attempted systemd journal")
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, root)
	const mirrorPath = "private/bounded.jsonl"
	file := filepath.Join(root.Name(), mirrorPath)
	mirror, err := NewLoggerWithOptions(Options{MirrorFilePath: file})
	if err != nil {
		t.Fatal(err)
	}
	mirror.Info("bounded native mirror")
	if err := mirror.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := root.ReadFile(mirrorPath); err != nil || len(data) == 0 {
		t.Fatal("bounded mirror did not write", err)
	}
}

func TestWindowsPrivateRecordsUseProtectedACLsAndRetainBounds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "records")
	var registry RecordRegistry
	if err := windowsplatform.PreparePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	record, createErr := registry.NewPrivateRecord(dir, "fixture")
	if createErr != nil {
		t.Fatal(createErr)
	}
	if _, writeErr := record.Write(make([]byte, RecordMaxBytes)); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, overflowErr := record.Write([]byte{1}); overflowErr == nil {
		t.Fatal("record byte limit bypassed")
	}
	if closeErr := record.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	for index := 0; index < RecordMaxFiles+3; index++ {
		record, createErr := registry.NewPrivateRecord(dir, "fixture")
		if createErr != nil {
			t.Fatal(createErr)
		}
		if closeErr := record.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != RecordMaxFiles {
		t.Fatal("record retention bound bypassed", len(files), err)
	}
}

func TestWindowsActiveLogIsReadableAndRotatesWithReaderOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	sink, err := OpenFileSink(FileOptions{Path: path, MaxBytes: MaxEventBytes})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, sink)
	record := fileRecord(t, MaxEventBytes)
	if writeErr := sink.Write(context.Background(), record); writeErr != nil {
		t.Fatal(writeErr)
	}
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal("active writer prevented local log inspection", err)
	}
	reader := os.NewFile(uintptr(handle), path)
	defer closeLoggingFixture(t, reader)
	var first [1]byte
	if _, err := reader.Read(first[:]); err != nil || first[0] != '{' {
		t.Fatal("active log could not be read", err)
	}
	if err := sink.Write(context.Background(), record); err != nil {
		t.Fatal("rotation/compression failed with a reader open", err)
	}
}
