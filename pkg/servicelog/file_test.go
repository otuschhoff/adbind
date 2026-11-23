package servicelog

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func testDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", "adbind-w15-servicelog-")
	if err != nil {
		t.Fatal(err)
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(absolute); err != nil {
			t.Error(err)
		}
	})
	return absolute
}

func openFixtureRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func openFixtureFile(t *testing.T, path string, flags int) *os.File {
	t.Helper()
	root := openFixtureRoot(t, filepath.Dir(path))
	file, err := root.OpenFile(filepath.Base(path), flags, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func writeEvents(t *testing.T, path string, compressed bool, events ...logging.Event) {
	t.Helper()
	file := openFixtureFile(t, path, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	if compressed {
		writeGzipEvents(t, file, events)
		return
	}
	for _, e := range events {
		record, err := logging.EncodeEvent(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString(record.Line); err != nil {
			t.Fatal(err)
		}
	}
}

func writeGzipEvents(t *testing.T, file *os.File, events []logging.Event) {
	t.Helper()
	writer := gzip.NewWriter(file)
	for _, e := range events {
		record, err := logging.EncodeEvent(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(record.Line)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRealFileFilteredGzipTail(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	writeEvents(t, fmt.Sprintf("%s.%020d.gz", path, 1), true, testEvent("hit-1"), testEvent("ignore"), testEvent("hit-2"))
	writeEvents(t, fmt.Sprintf("%s.%020d", path, 2), false, testEvent("hit-3"), testEvent("ignore"))
	writeEvents(t, filepath.Join(filepath.Dir(path), "adbind-20261009-061000.jsonl"), false, testEvent("hit-4"), testEvent("ignore"))
	var got []string
	err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 2, Grep: "^hit"},
		func(e logging.Event) error { got = append(got, e.Message); return nil })
	if err != nil || strings.Join(got, ",") != "hit-3,hit-4" {
		t.Fatalf("filtered tail: %v %v", got, err)
	}

	count := 0
	err = Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 100, Grep: "absent"},
		func(logging.Event) error { count++; return nil })
	if err != nil || count != 0 {
		t.Fatalf("empty query: %d %v", count, err)
	}
	stop := errors.New("stop")
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 1},
		func(logging.Event) error { return stop }); !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

func TestFollowDoesNotRetryConsumerGap(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	writeEvents(t, path, false, testEvent("first"), testEvent("second"))
	calls := 0
	err := Query(t.Context(), Source{Kind: "file", Path: path}, Options{Follow: true, Lines: 2}, func(logging.Event) error {
		calls++
		return ErrGap
	})
	if !errors.Is(err, ErrGap) || calls != 1 {
		t.Fatalf("callback error should stop follow without retry: err=%v calls=%d", err, calls)
	}
}

func TestRealFileMissingCorruptAndOversized(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	emit := func(logging.Event) error { t.Error("unexpected output"); return nil }
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 1}, emit); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	archive := fmt.Sprintf("%s.%020d.gz", path, 1)
	if err := os.WriteFile(archive, []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 1}, emit); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", logging.MaxEventBytes+1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 1}, emit); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
}

func TestRealWriterFollowRotationAndRestart(t *testing.T) {
	dir := filepath.Join(testDir(t), "private")
	path := filepath.Join(dir, "adbind.jsonl")
	active := filepath.Join(dir, "adbind-20261009-060000.jsonl")
	sink, openErr := logging.OpenFileSink(logging.FileOptions{
		Path: active, FamilyPath: path,
		MaxBytes: logging.MaxEventBytes, MaxRetainedFiles: 20,
	})
	if openErr != nil {
		t.Fatal(openErr)
	}
	defer func() {
		if closeErr := sink.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	write := func(message string) {
		t.Helper()
		record, encodeErr := logging.EncodeEvent(testEvent(message))
		if encodeErr != nil {
			t.Fatal(encodeErr)
		}
		if writeErr := sink.Write(context.Background(), record); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	write("initial")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	events := make(chan string, 16)
	done := make(chan error, 1)
	go func() {
		done <- Query(ctx, Source{Kind: "file", Path: path}, Options{Lines: 1, Follow: true},
			func(e logging.Event) error { events <- e.Message; return nil })
	}()
	expect := func(message string) {
		t.Helper()
		select {
		case got := <-events:
			if got != message {
				t.Fatalf("got %q, want %q", got[:min(60, len(got))], message[:min(60, len(message))])
			}
		case queryErr := <-done:
			t.Fatalf("query terminated: %v", queryErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	expect("initial")
	largeA, largeB := "A"+strings.Repeat("x", 40000), "B"+strings.Repeat("x", 40000)
	write(largeA)
	write(largeB)
	expect(largeA)
	expect(largeB)
	write("identical")
	write("identical")
	expect("identical")
	expect("identical")
	if closeErr := sink.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	sink, openErr = logging.OpenFileSink(logging.FileOptions{
		Path:       filepath.Join(dir, "adbind-20261009-060001.jsonl"),
		FamilyPath: path, MaxBytes: logging.MaxEventBytes, MaxRetainedFiles: 20,
	})
	if openErr != nil {
		t.Fatal(openErr)
	}
	write("after-restart")
	expect("after-restart")
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	select {
	case extra := <-events:
		t.Fatalf("duplicate follow output: %q", extra)
	default:
	}
}

func TestFollowZeroHistoryAndPartialAppend(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	writeEvents(t, path, false, testEvent("old"))
	f, err := compile(Options{Lines: 0, Follow: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	previous, history, err := snapshot(ctx, path, f, nil, true)
	if err != nil || len(history.items) != 0 {
		t.Fatalf("zero history: %v %v", history, err)
	}
	file := openFixtureFile(t, path, os.O_APPEND|os.O_WRONLY)
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	record, err := logging.EncodeEvent(testEvent("new"))
	if err != nil {
		t.Fatal(err)
	}
	if _, writeErr := file.WriteString(record.Line[:10]); writeErr != nil {
		t.Fatal(writeErr)
	}
	previous, history, err = snapshot(ctx, path, f, previous, false)
	if err != nil || len(history.items) != 0 {
		t.Fatalf("partial append: %v %v", history, err)
	}
	if _, writeErr := file.WriteString(record.Line[10:]); writeErr != nil {
		t.Fatal(writeErr)
	}
	_, history, err = snapshot(ctx, path, f, previous, false)
	if err != nil || len(history.items) != 1 || history.items[0].event.Message != "new" {
		t.Fatalf("completed append: %v %v", history, err)
	}
}

func TestFollowTruncationIsExplicitGap(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	writeEvents(t, path, false, testEvent("old"))
	f, _ := compile(Options{Lines: 0, Follow: true}, time.Now())
	previous, _, err := snapshot(context.Background(), path, f, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := snapshot(context.Background(), path, f, previous, false); !errors.Is(err, ErrGap) {
		t.Fatal(err)
	}
}

func TestRealFileTailByteCapAndCorruptGzipTrailer(t *testing.T) {
	dir := testDir(t)
	path := filepath.Join(dir, "adbind.jsonl")
	events := make([]logging.Event, 145)
	for i := range events {
		events[i] = testEvent(strings.Repeat("x", 60000))
	}
	writeEvents(t, path, false, events...)
	emit := func(logging.Event) error { t.Error("partial output before validation"); return nil }
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: len(events)}, emit); !errors.Is(err, ErrLimit) {
		t.Fatalf("tail cap not enforced: %v", err)
	}
	count := 0
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 2},
		func(logging.Event) error { count++; return nil }); err != nil || count != 2 {
		t.Fatalf("bounded small tail of large file: %d %v", count, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	archive := fmt.Sprintf("%s.%020d.gz", path, 1)
	writeEvents(t, archive, true, testEvent("valid record"))
	root := openFixtureRoot(t, dir)
	archiveName := filepath.Base(archive)
	data, err := root.ReadFile(archiveName)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := root.WriteFile(archiveName, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 1}, emit); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("gzip checksum not checked: %v", err)
	}
}

func TestLogFamilyUsesCanonicalNames(t *testing.T) {
	t.Parallel()
	path := filepath.Join(testDir(t), "adbind.jsonl")
	archive := fmt.Sprintf("%s.%020d", path, uint64(math.MaxUint64))
	writeEvents(t, archive, false, testEvent("uncompressed duplicate"))
	writeEvents(t, archive+".gz", true, testEvent("archive"))
	writeEvents(t, filepath.Join(filepath.Dir(path), "adbind-20261123-090844.jsonl"), false, testEvent("timestamped"))
	writeEvents(t, path, false, testEvent("active"))
	for _, name := range []string{
		"adbind.jsonl.1",
		"adbind.jsonl.00000000000000000000",
		"adbind.jsonl.18446744073709551616",
		"adbind-20260230-090844.jsonl",
	} {
		writeEvents(t, filepath.Join(filepath.Dir(path), name), false, testEvent(name))
	}

	var got []string
	err := Query(t.Context(), Source{Kind: "file", Path: path}, Options{Lines: 10}, func(e logging.Event) error {
		got = append(got, e.Message)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"archive", "active", "timestamped"}
	if !slices.Equal(got, want) {
		t.Fatalf("log records = %q, want %q", got, want)
	}
}

func TestSnapshotArchiveSequenceAtUint64Limit(t *testing.T) {
	t.Parallel()
	path := filepath.Join(testDir(t), "adbind.jsonl")
	archive := func(n uint64) string { return fmt.Sprintf("%s.%020d.gz", path, n) }
	writeEvents(t, archive(math.MaxUint64-1), true, testEvent("old"))
	f, err := compile(Options{Lines: 10, Follow: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	previous, _, err := snapshot(t.Context(), path, f, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	last := archive(math.MaxUint64)
	writeEvents(t, last, true, testEvent("new"))
	previous, history, err := snapshot(t.Context(), path, f, previous, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(history.items) != 1 || history.items[0].event.Message != "new" {
		t.Fatalf("follow history = %v, want only the new record", history.items)
	}
	if err := os.Remove(last); err != nil {
		t.Fatal(err)
	}
	if _, _, err := snapshot(t.Context(), path, f, previous, false); !errors.Is(err, ErrGap) {
		t.Fatalf("archive sequence reset: got %v, want ErrGap", err)
	}
}

func TestCrashDualArchiveRepresentationAndRetentionGap(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	plain := fmt.Sprintf("%s.%020d", path, 1)
	writeEvents(t, plain, false, testEvent("once"))
	writeEvents(t, plain+".gz", true, testEvent("once"))
	writeEvents(t, path, false, testEvent("active"))
	f, _ := compile(Options{Lines: 100, Follow: true}, time.Now())
	previous, history, err := snapshot(context.Background(), path, f, nil, true)
	if err != nil || len(history.items) != 2 {
		t.Fatalf("dual representation duplicated: %v %v", history, err)
	}
	if err := os.Remove(plain); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(plain + ".gz"); err != nil {
		t.Fatal(err)
	}
	writeEvents(t, fmt.Sprintf("%s.%020d.gz", path, 3), true, testEvent("past gap"))
	if _, _, err := snapshot(context.Background(), path, f, previous, false); !errors.Is(err, ErrGap) {
		t.Fatalf("retention loss not reported: %v", err)
	}
}

func TestFileCountCapAndCanceledQuery(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	for i := 1; i <= MaxFiles+1; i++ {
		writeEvents(t, fmt.Sprintf("%s.%020d", path, i), false)
	}
	if _, err := family(context.Background(), path); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Query(ctx, Source{Kind: "file", Path: path}, Options{Lines: 1},
		func(logging.Event) error { t.Error("unexpected output"); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestByteIdenticalAppendPreservedAcrossCompressionMigration(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	identical := testEvent("byte-identical")
	writeEvents(t, path, false, identical, identical)
	f, _ := compile(Options{Follow: true}, time.Now())
	previous, _, err := snapshot(context.Background(), path, f, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	record, err := logging.EncodeEvent(identical)
	if err != nil {
		t.Fatal(err)
	}
	file := openFixtureFile(t, path, os.O_APPEND|os.O_WRONLY)
	if _, writeErr := file.WriteString(record.Line + record.Line); writeErr != nil {
		t.Fatal(errors.Join(writeErr, file.Close()))
	}
	if closeErr := file.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	previous, history, err := snapshot(context.Background(), path, f, previous, false)
	if err != nil || len(history.items) != 2 ||
		history.items[0].event != record.Event || history.items[1].event != record.Event {
		t.Fatalf("two truly byte-identical appends were deduplicated: %+v %v", history, err)
	}
	plain := fmt.Sprintf("%s.%020d", path, 1)
	if renameErr := os.Rename(path, plain); renameErr != nil {
		t.Fatal(renameErr)
	}
	writeEvents(t, plain+".gz", true, identical, identical, identical, identical)
	if removeErr := os.Remove(plain); removeErr != nil {
		t.Fatal(removeErr)
	}
	writeEvents(t, path, false)
	_, history, err = snapshot(context.Background(), path, f, previous, false)
	if err != nil || len(history.items) != 0 {
		t.Fatalf("compression migration replayed consumed events: %+v %v", history, err)
	}
}

func TestOutOfOrderTimestampsUseStableRecordOrder(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	late, early, middle := testEvent("first-late"), testEvent("second-early"), testEvent("third-middle")
	late.Timestamp = late.Timestamp.Add(10 * time.Second)
	early.Timestamp = early.Timestamp.Add(-10 * time.Second)
	writeEvents(t, fmt.Sprintf("%s.%020d.gz", path, 1), true, late, early)
	writeEvents(t, path, false, middle)
	var got []logging.Event
	err := Query(context.Background(), Source{Kind: "file", Path: path}, Options{Lines: 3},
		func(e logging.Event) error { got = append(got, e); return nil })
	if err != nil || len(got) != 3 || got[0] != late || got[1] != early || got[2] != middle {
		t.Fatalf("timestamp reordering changed ingestion order: %+v %v", got, err)
	}
	got = nil
	err = Query(context.Background(), Source{Kind: "file", Path: path},
		Options{Lines: 1, Since: middle.Timestamp.Format(time.RFC3339Nano)},
		func(e logging.Event) error { got = append(got, e); return nil })
	if err != nil || len(got) != 1 || got[0] != middle {
		t.Fatalf("time filter/tail order with out-of-order timestamps: %+v %v", got, err)
	}
}

func TestFileByteBudgetUsesCompleteEncodedOutput(t *testing.T) {
	path := filepath.Join(testDir(t), "adbind.jsonl")
	sparse := `{"schema_version":1,"timestamp":"2026-10-09T06:00:00Z","severity":6,"event_id":1000}` + "\n"
	if err := os.WriteFile(path, []byte(sparse), 0o600); err != nil {
		t.Fatal(err)
	}
	f, _ := compile(Options{Lines: 1}, time.Now())
	_, history, err := snapshot(context.Background(), path, f, nil, true)
	if err != nil || len(history.items) != 1 {
		t.Fatalf("sparse valid event: %+v %v", history, err)
	}
	record, err := logging.EncodeEvent(history.items[0].event)
	if err != nil {
		t.Fatal(err)
	}
	if history.bytes != len(record.Line) || history.bytes <= len(sparse) {
		t.Fatalf("budget counted sparse input instead of complete output: %d input=%d output=%d",
			history.bytes, len(sparse), len(record.Line))
	}
}
