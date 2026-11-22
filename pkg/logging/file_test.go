package logging

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func privateFixtureFile(t *testing.T, path string, contents string) {
	t.Helper()
	file, err := openLogFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(file, contents); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func fileRecord(t *testing.T, size int) Record {
	t.Helper()
	record, err := EncodeEvent(fixtureEvent(SevInfo, strings.Repeat("a", size)))
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestDefaultTenMiBFilesSevenCompressedArchives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	sink, err := OpenFileSink(FileOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, sink)
	record := fileRecord(t, MaxEventBytes)
	if len(record.Line) != MaxEventBytes {
		t.Fatal("fixture does not exercise exact cap")
	}
	// Exact 160 events fill 10 MiB. Eight rotations evict archive one.
	for i := 0; i < 160*8+1; i++ {
		if writeErr := sink.Write(context.Background(), record); writeErr != nil {
			t.Fatal("rotation/compression failed", i, writeErr)
		}
		if sink.size > 10<<20 {
			t.Fatal("file cap exceeded", sink.size)
		}
	}
	files, err := sink.archives()
	if err != nil || len(files) != 7 || files[0].sequence != 2 {
		t.Fatal("default archive retention", files, err)
	}
	for _, item := range files {
		if !strings.HasSuffix(item.path, ".gz") {
			t.Fatal("default archives are not compressed")
		}
		file, err := openLogFile(item.path, false)
		if err != nil {
			t.Fatal(err)
		}
		reader, err := gzip.NewReader(file)
		if err != nil {
			t.Fatal(errors.Join(err, file.Close()))
		}
		const archiveBytes = 10 << 20
		n, readErr := io.Copy(io.Discard, io.LimitReader(reader, archiveBytes+1))
		if closeErr := errors.Join(reader.Close(), file.Close()); closeErr != nil {
			t.Error(closeErr)
		}
		if readErr != nil || n != archiveBytes {
			t.Fatal("archive corruption/size", n, readErr)
		}
	}
	if _, err := os.Stat(path + ".compressing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("scratch file remains after rotation", err)
	}
}

func TestInterruptedCompressionRecoveryAndPartialActiveTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	if err := PrepareRecordDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	record := fileRecord(t, 100)
	privateFixtureFile(t, path+".00000000000000000001", record.Line)
	privateFixtureFile(t, path+".compressing", "interrupted gzip")
	privateFixtureFile(t, path, record.Line+`{"partial":`)
	sink, err := OpenFileSink(FileOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if sink.size != int64(len(record.Line)) {
		t.Fatal("partial tail not rolled back", sink.size)
	}
	if closeErr := sink.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	files, err := sink.archives()
	if err != nil || len(files) != 1 || !strings.HasSuffix(files[0].path, ".gz") {
		t.Fatal("pending archive recovery failed", files, err)
	}
	// Simulate crash after gzip publication but before original removal.
	privateFixtureFile(t, path+".00000000000000000001", record.Line)
	sink, err = OpenFileSink(FileOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := sink.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	files, err = sink.archives()
	if err != nil || len(files) != 1 {
		t.Fatal("published/source pair not recovered", files, err)
	}
	file, err := os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(file)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil || !json.Valid(data) {
		t.Fatal("partial active file recovery failed", err)
	}
}

func TestUncompressedRetentionOwnerAndFileCap(t *testing.T) {
	compress := false
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	opts := FileOptions{Path: path, MaxBytes: MaxEventBytes, MaxRetainedFiles: 2, Compress: &compress}
	sink, err := OpenFileSink(opts)
	if err != nil {
		t.Fatal(err)
	}
	if other, openErr := OpenFileSink(opts); openErr == nil {
		closeLoggingFixture(t, other)
		t.Fatal("second writer acquired owned path")
	}
	record := fileRecord(t, MaxEventBytes)
	for i := 0; i < 5; i++ {
		if writeErr := sink.Write(context.Background(), record); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	files, err := sink.archives()
	if err != nil || len(files) != 2 || files[0].sequence != 3 || strings.HasSuffix(files[0].path, ".gz") {
		t.Fatal("uncompressed retention failed", files, err)
	}
	if writeErr := sink.Write(context.Background(), Record{Line: strings.Repeat("a", MaxEventBytes+1)}); writeErr == nil {
		t.Fatal("oversized event accepted")
	}
	if closeErr := sink.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	sink, err = OpenFileSink(opts)
	if err != nil {
		t.Fatal("restart did not release single-owner lock", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFileSinkFailureVisibleAndRetryWithoutPartialRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	sink, err := OpenFileSink(FileOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, sink)
	// A closed descriptor produces a real OS write failure without altering
	// host quotas, permissions, or filling a shared filesystem.
	if err := sink.file.Close(); err != nil {
		t.Fatal(err)
	}
	record := fileRecord(t, 100)
	if err := sink.Write(context.Background(), record); err == nil {
		t.Fatal("OS write failure reported success")
	}
	if err := sink.Write(context.Background(), record); err != nil {
		t.Fatal("failed write did not recover", err)
	}
	if sink.size != int64(len(record.Line)) {
		t.Fatal("partial/duplicate record survived retry", sink.size)
	}
}

func TestFileSinkRejectsLegacyOversizeAndUnsafePaths(t *testing.T) {
	for _, contents := range []string{"old unstructured log\n", "legacy without newline", strings.Repeat("a", MaxEventBytes+1)} {
		path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
		if err := PrepareRecordDir(filepath.Dir(path)); err != nil {
			t.Fatal(err)
		}

		privateFixtureFile(t, path, contents)
		if sink, err := OpenFileSink(FileOptions{Path: path, MaxBytes: MaxEventBytes}); err == nil {
			closeLoggingFixture(t, sink)
			t.Fatal("legacy/oversized file silently adopted")
		}
	}
	if _, err := OpenFileSink(FileOptions{Path: "relative.jsonl"}); err == nil {
		t.Fatal("relative private path accepted")
	}
}

func TestPendingArchivesCountAndScratchBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	if err := PrepareRecordDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	record := fileRecord(t, 10)
	for i := 1; i <= 9; i++ {
		privateFixtureFile(t, fmt.Sprintf("%s.%020d", path, i), record.Line)
	}
	sink, err := OpenFileSink(FileOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, sink)
	files, err := sink.archives()
	if err != nil || len(files) != 7 || files[0].sequence != 3 {
		t.Fatal("pending archives did not count toward retention", files, err)
	}
	var buffer bytes.Buffer
	writer := limitedLogWriter{writer: &buffer, left: 32}
	if _, err := writer.Write(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte{1}); err == nil || buffer.Len() != 32 {
		t.Fatal("scratch cap exceeded", buffer.Len(), err)
	}
}

func TestCorruptPublishedArchiveDoesNotDiscardSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	if err := PrepareRecordDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	source := path + ".00000000000000000001"
	privateFixtureFile(t, source, fileRecord(t, 10).Line)
	privateFixtureFile(t, source+".gz", "corrupt published archive")
	if sink, err := OpenFileSink(FileOptions{Path: path}); err == nil {
		closeLoggingFixture(t, sink)
		t.Fatal("corrupt archive silently accepted")
	} else if !errors.Is(err, gzip.ErrHeader) || strings.Contains(err.Error(), "corrupt published archive") {
		t.Fatalf("expected gzip header error without archive contents: %v", err)
	}

	if _, err := os.Stat(source); err != nil {
		t.Fatal("original discarded before publication validation", err)
	}
}

func TestCompressionScratchPartialWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"short", nil, io.ErrShortWrite},
		{"failed", os.ErrClosed, os.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := limitedLogWriter{left: 8, writer: legacyWriterFunc(func([]byte) (int, error) { return 2, tc.err })}
			n, err := w.Write([]byte("private"))
			if n != 2 || w.left != 6 || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("partial write: n=%d left=%d err=%v", n, w.left, err)
			}
		})
	}
}

func TestTimestampedRunsShareRetentionAndOwnership(t *testing.T) {
	base := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	if err := PrepareRecordDir(filepath.Dir(base)); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	record := fileRecord(t, 50)
	for i := 0; i < 12; i++ {
		path := withTimestampSuffix(base, start.Add(time.Duration(i)*time.Second))
		sink, err := OpenFileSink(FileOptions{Path: path, FamilyPath: base})
		if err != nil {
			t.Fatal(err)
		}
		otherPath := withTimestampSuffix(base, start.Add(time.Duration(i+1)*time.Second))
		if owner, openErr := OpenFileSink(FileOptions{Path: otherPath, FamilyPath: base}); openErr == nil {
			closeLoggingFixture(t, owner)
			t.Fatal("another timestamped process bypassed family owner lock")
		}
		if writeErr := sink.Write(context.Background(), record); writeErr != nil {
			t.Fatal(writeErr)
		}
		if closeErr := sink.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		files, err := sink.archives()
		if err != nil || len(files) != min(i, 7) {
			t.Fatal("timestamped restart bypassed retention", i, len(files), err)
		}
		entries, err := os.ReadDir(filepath.Dir(base))
		if err != nil || len(entries) > 9 { // one active, seven archives, owner lock
			t.Fatal("unbounded previous runs/scratch files", len(entries), err)
		}
	}
	// Switching the suffix option off and on must share the same retention
	// namespace, including the previous unsuffixed active file.
	for _, opts := range []FileOptions{{Path: base}, {Path: withTimestampSuffix(base, start.Add(time.Hour)), FamilyPath: base}} {
		sink, err := OpenFileSink(opts)
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := sink.Write(context.Background(), record); writeErr != nil {
			t.Fatal(writeErr)
		}
		if closeErr := sink.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		entries, err := os.ReadDir(filepath.Dir(base))
		if err != nil || len(entries) != 9 {
			t.Fatal("suffix option change bypassed retention", len(entries), err)
		}
	}
}
