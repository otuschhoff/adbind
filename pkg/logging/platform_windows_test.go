package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func TestWindowsLoggerIgnoresSystemdEnvironmentAndRejectsUnboundedMirror(t *testing.T) {
	t.Setenv("INVOCATION_ID", "synthetic")
	t.Setenv("JOURNAL_STREAM", "synthetic")
	logger, err := NewLogger(true)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	if logger.useJournal || logger.journalEnabled || logger.journalConnected || !logger.useStdout {
		t.Fatal("Windows logger attempted systemd journal")
	}
	file := filepath.Join(t.TempDir(), "not-created.log")
	if _, err := NewLoggerWithOptions(Options{MirrorFilePath: file}); err == nil || !strings.Contains(err.Error(), "W11") {
		t.Fatal("unbounded Windows mirror silently enabled", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("rejected mirror created a file", err)
	}
}

func TestWindowsPrivateRecordsUseProtectedACLsAndRetainBounds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "records")
	if err := windowsplatform.PreparePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	record, err := NewPrivateRecord(dir, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := record.Write(make([]byte, RecordMaxBytes)); err != nil {
		t.Fatal(err)
	}
	if _, err := record.Write([]byte{1}); err == nil {
		t.Fatal("record byte limit bypassed")
	}
	if err := record.Close(); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < RecordMaxFiles+3; index++ {
		record, err := NewPrivateRecord(dir, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		if err := record.Close(); err != nil {
			t.Fatal(err)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != RecordMaxFiles {
		t.Fatal("record retention bound bypassed", len(files), err)
	}
}
