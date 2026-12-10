package logging

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FileOptions configures the active path, rotation size, and archive retention.
// Zero MaxBytes and MaxRetainedFiles use 10 MiB and seven files; nil Compress enables gzip.
type FileOptions struct {
	Path string
	// FamilyPath is the unsuffixed path for timestamped active files. All runs
	// share its owner lock, scratch path and bounded archive namespace.
	FamilyPath       string
	MaxBytes         int64
	MaxRetainedFiles int
	Compress         *bool
}

// FileSink is owned by exactly one sink worker. Compression is serial with
// writes: one job and one fixed scratch path, with no auxiliary disk spool.
type FileSink struct {
	opts       FileOptions
	file       *os.File
	lock       *os.File
	size       int64
	sequence   uint64
	closed     bool
	compressed bool
}

type archive struct {
	sequence uint64
	path     string
}

const (
	defaultFileMaxBytes      = 10 << 20
	defaultFileMaxRetained   = 7
	maxFileSinkBytes         = 1 << 30
	maxFileSinkRetained      = 1000
	archiveSequenceDigits    = 20
	gzipArchiveSizeAllowance = 1 << 20
)

// OpenFileSink checks that the log path is canonical and absolute, prepares
// its private directory, and acquires the log family's ownership lock before
// recovering rotation state and opening the active file.
func OpenFileSink(opts FileOptions) (_ *FileSink, err error) {
	if opts.MaxBytes == 0 {
		opts.MaxBytes = defaultFileMaxBytes
	}
	if opts.MaxRetainedFiles == 0 {
		opts.MaxRetainedFiles = defaultFileMaxRetained
	}
	if !filepath.IsAbs(opts.Path) || filepath.Clean(opts.Path) != opts.Path || opts.MaxBytes < MaxEventBytes ||
		opts.MaxBytes > maxFileSinkBytes || opts.MaxRetainedFiles < 1 || opts.MaxRetainedFiles > maxFileSinkRetained {
		return nil, errors.New("invalid bounded log file options; use an absolute private path")
	}
	if opts.FamilyPath != "" && (!filepath.IsAbs(opts.FamilyPath) || filepath.Clean(opts.FamilyPath) != opts.FamilyPath ||
		filepath.Dir(opts.FamilyPath) != filepath.Dir(opts.Path)) {
		return nil, errors.New("log family requires a canonical absolute path in the same private directory")
	}
	if prepareErr := PrepareRecordDir(filepath.Dir(opts.Path)); prepareErr != nil {
		return nil, prepareErr
	}
	sink := &FileSink{opts: opts, compressed: opts.Compress == nil || *opts.Compress}
	defer func() {
		if err != nil {
			err = errors.Join(err, sink.Close())
		}
	}()
	sink.lock, err = openExistingOrCreate(sink.archiveBase() + ".lock")
	if err != nil {
		return nil, err
	}
	if err = lockLogFile(sink.lock); err != nil {
		return nil, fmt.Errorf("log file already has an owner: %w", err)
	}
	if err = sink.recover(context.Background()); err != nil {
		return nil, fmt.Errorf("recover bounded log: %w", err)
	}
	if err = sink.openActive(); err != nil {
		return nil, err
	}
	return sink, nil
}

func (s *FileSink) archiveBase() string {
	if s.opts.FamilyPath != "" {
		return s.opts.FamilyPath
	}
	return s.opts.Path
}

func openExistingOrCreate(path string) (*os.File, error) {
	file, err := openLogFile(path, true)
	if errors.Is(err, os.ErrExist) {
		return openLogFile(path, false)
	}
	return file, err
}

func (s *FileSink) archives() ([]archive, error) {
	entries, err := os.ReadDir(filepath.Dir(s.opts.Path))
	if err != nil {
		return nil, fmt.Errorf("list log archives: %w", err)
	}
	prefix := filepath.Base(s.archiveBase()) + "."
	var result []archive
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		number := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".gz")
		if len(number) != archiveSequenceDigits {
			continue
		}
		sequence, err := strconv.ParseUint(number, 10, 64)
		if err != nil || sequence == 0 || fmt.Sprintf("%020d", sequence) != number {
			continue
		}
		path := filepath.Join(filepath.Dir(s.opts.Path), name)
		if err := s.inspectArchive(path); err != nil {
			return nil, err
		}
		result = append(result, archive{sequence: sequence, path: path})
		s.sequence = max(s.sequence, sequence)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].sequence == result[j].sequence {
			return result[i].path < result[j].path
		}
		return result[i].sequence < result[j].sequence
	})
	return result, nil
}

func (s *FileSink) inspectArchive(path string) error {
	file, err := openLogFile(path, false)
	if err != nil {
		return err
	}
	info, statErr := file.Stat()
	closeErr := file.Close()
	if statErr != nil {
		return fmt.Errorf("inspect log archive: %w", errors.Join(statErr, closeErr))
	}
	if closeErr != nil {
		return fmt.Errorf("close inspected log archive: %w", closeErr)
	}
	// gzip overhead is bounded by the writer limit, not the input file cap.
	limit := s.opts.MaxBytes
	if strings.HasSuffix(path, ".gz") {
		limit += gzipArchiveSizeAllowance
	}
	if info.Size() > limit {
		return errors.New("log archive exceeds bounded storage")
	}
	return nil
}

func (s *FileSink) retain() error {
	return s.trimArchives(s.opts.MaxRetainedFiles)
}

func (s *FileSink) trimArchives(keep int) error {
	files, err := s.archives()
	if err != nil {
		return err
	}
	for len(files) > keep {
		if err := os.Remove(files[0].path); err != nil {
			return fmt.Errorf("remove oldest log archive: %w", err)
		}
		files = files[1:]
	}
	return nil
}

// Remove only a family member that passed the normal private-file checks.
func removeStaleLog(path string) error {
	file, err := openLogFile(path, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close stale log before removal: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale log: %w", err)
	}
	return nil
}

func (s *FileSink) recover(ctx context.Context) error {
	if err := removeStaleLog(s.archiveBase() + ".compressing"); err != nil {
		return fmt.Errorf("clean compression scratch file: %w", err)
	}
	files, err := s.archives()
	if err != nil {
		return err
	}
	for _, item := range files {
		if cleanupErr := s.cleanPublishedArchiveSource(ctx, item.path); cleanupErr != nil {
			return cleanupErr
		}
	}
	if retainErr := s.retain(); retainErr != nil {
		return retainErr
	}
	files, err = s.archives()
	if err != nil {
		return err
	}
	for _, item := range files {
		if !s.compressed || strings.HasSuffix(item.path, ".gz") {
			continue
		}
		if err := s.compress(ctx, item.path); err != nil {
			return err
		}
	}
	return s.adoptPreviousRuns(ctx)
}

// A published gzip and its source can coexist after a crash. Publication
// occurs only after a successful compressor close, file sync and handle close.
func (s *FileSink) cleanPublishedArchiveSource(ctx context.Context, path string) error {
	source, compressed := strings.CutSuffix(path, ".gz")
	if !compressed {
		return nil
	}
	if err := s.validateCompressed(ctx, path); err != nil {
		return err
	}
	if err := removeStaleLog(source); err != nil {
		return fmt.Errorf("clean published archive source: %w", err)
	}
	return nil
}

func (s *FileSink) makeArchiveRoom() error {
	return s.trimArchives(s.opts.MaxRetainedFiles - 1)
}

func (s *FileSink) nextArchive() (string, error) {
	if s.sequence == ^uint64(0) {
		return "", errors.New("log archive sequence exhausted")
	}
	s.sequence++
	return fmt.Sprintf("%s.%020d", s.archiveBase(), s.sequence), nil
}

func (s *FileSink) adoptPreviousRuns(ctx context.Context) error {
	base := filepath.Base(s.archiveBase())
	extension := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, extension) + "-"
	entries, err := os.ReadDir(filepath.Dir(s.opts.Path))
	if err != nil {
		return fmt.Errorf("list previous log runs: %w", err)
	}
	var previous []string
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(filepath.Dir(s.opts.Path), name)
		if path == s.opts.Path {
			continue
		}
		if s.opts.FamilyPath != "" && path == s.opts.FamilyPath {
			previous = append(previous, path)
			continue
		}
		if isPreviousRun(name, prefix, extension) {
			previous = append(previous, path)
		}
	}
	sort.Strings(previous)
	for _, path := range previous {
		if err := s.archivePreviousRun(ctx, path); err != nil {
			return err
		}
	}
	return nil
}

func isPreviousRun(name, prefix, extension string) bool {
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, extension) {
		return false
	}
	stamp := strings.TrimSuffix(strings.TrimPrefix(name, prefix), extension)
	if len(stamp) != 15 {
		return false
	}
	_, err := time.Parse("20060102-150405", stamp)
	return err == nil
}

func (s *FileSink) archivePreviousRun(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("recover previous log runs: %w", err)
	}
	// Validate/recover a previous active file before closing its handle and
	// publishing it as an archive. Never adopt old plaintext diagnostics.
	probe := &FileSink{opts: FileOptions{Path: path, MaxBytes: s.opts.MaxBytes}}
	if err := probe.openActive(); err != nil {
		return err
	}
	if err := probe.Close(); err != nil {
		return err
	}
	if err := s.makeArchiveRoom(); err != nil {
		return err
	}
	archive, err := s.nextArchive()
	if err != nil {
		return err
	}
	if err := os.Rename(path, archive); err != nil {
		return fmt.Errorf("archive previous log run: %w", err)
	}
	if s.compressed {
		return s.compress(ctx, archive)
	}
	return nil
}

func (s *FileSink) openActive() error {
	file, err := openExistingOrCreate(s.opts.Path)
	if err != nil {
		return err
	}
	fail := func(err error) error { return errors.Join(err, file.Close()) }
	info, err := file.Stat()
	if err != nil {
		return fail(err)
	}
	if info.Size() > s.opts.MaxBytes {
		return fail(errors.New("existing active log exceeds file cap"))
	}
	reader := bufio.NewReaderSize(file, MaxEventBytes)
	var complete int64
	for {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, io.EOF) {
			if err := discardPartialEvent(file, line, complete); err != nil {
				return fail(err)
			}
			break
		}
		if readErr != nil {
			return fail(errors.New("active log contains an oversized or unreadable event"))
		}
		var event Event
		if err := json.Unmarshal(line, &event); err != nil || event.SchemaVersion != 1 || event.ID == 0 {
			return fail(errors.New("active log is not JSON-lines; explicitly migrate legacy logs"))
		}
		complete += int64(len(line))
	}
	if _, err := file.Seek(complete, io.SeekStart); err != nil {
		return fail(err)
	}
	s.file, s.size = file, complete
	return nil
}

func discardPartialEvent(file *os.File, line []byte, complete int64) error {
	if len(line) == 0 {
		return nil
	}
	if !strings.HasPrefix(strings.TrimSpace(string(line)), "{") {
		return errors.New("active log is not JSON-lines; explicitly migrate legacy logs")
	}
	if err := file.Truncate(complete); err != nil {
		return fmt.Errorf("truncate partial active log event: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync truncated active log: %w", err)
	}
	return nil
}

type limitedLogWriter struct {
	writer io.Writer
	left   int64
}

func (w *limitedLogWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > w.left {
		return 0, errors.New("compression scratch limit exceeded")
	}
	n, err := w.writer.Write(data)
	w.left -= int64(n)
	if err != nil {
		return n, fmt.Errorf("write compression scratch file: %w", err)
	}
	if n != len(data) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

type contextLogReader struct {
	ctx    context.Context
	reader io.Reader
}

func (s *FileSink) validateCompressed(ctx context.Context, path string) (err error) {
	file, err := openLogFile(path, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("read log archive gzip header: %w", err)
	}
	defer func() { err = errors.Join(err, reader.Close()) }()
	n, err := io.CopyBuffer(io.Discard, contextLogReader{ctx, io.LimitReader(reader, s.opts.MaxBytes+1)}, make([]byte, 32<<10))
	if err != nil {
		return fmt.Errorf("validate compressed log data: %w", err)
	}
	if n > s.opts.MaxBytes {
		return errors.New("compressed log expands beyond file cap")
	}
	return nil
}

func (r contextLogReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, fmt.Errorf("before reading log archive: %w", err)
	}
	n, err := r.reader.Read(data)
	switch err {
	case nil:
		return n, nil
	case io.EOF:
		return n, io.EOF
	default:
		return n, fmt.Errorf("read log archive data: %w", err)
	}
}

func (s *FileSink) compress(ctx context.Context, source string) (err error) {
	input, err := openLogFile(source, false)
	if err != nil {
		return err
	}
	defer func() {
		if input != nil {
			err = errors.Join(err, input.Close())
		}
	}()
	info, err := input.Stat()
	if err != nil {
		return fmt.Errorf("inspect log compression source: %w", err)
	}
	if info.Size() > s.opts.MaxBytes {
		return errors.New("uncompressed archive exceeds file cap")
	}
	scratch := s.archiveBase() + ".compressing"
	output, err := openLogFile(scratch, true)
	if err != nil {
		return err
	}
	writer := gzip.NewWriter(&limitedLogWriter{writer: output, left: s.opts.MaxBytes + (1 << 20)})
	_, copyErr := io.CopyBuffer(writer, contextLogReader{ctx, io.LimitReader(input, s.opts.MaxBytes+1)}, make([]byte, 32<<10))
	err = errors.Join(copyErr, writer.Close(), output.Sync(), output.Close())
	if err != nil {
		return fmt.Errorf("finish compressed log: %w", errors.Join(err, os.Remove(scratch)))
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, os.Remove(scratch))
	}
	destination := source + ".gz"
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("compression destination already exists or cannot be inspected"), err, os.Remove(scratch))
	}
	if err := os.Rename(scratch, destination); err != nil {
		return fmt.Errorf("publish compressed log: %w", errors.Join(err, os.Remove(scratch)))
	}
	// Close the source before removal, including on Windows.
	closeErr := input.Close()
	input = nil
	if closeErr != nil {
		return fmt.Errorf("close log compression source: %w", closeErr)
	}
	if err := os.Remove(source); err != nil {
		return fmt.Errorf("remove log compression source: %w", err)
	}
	return nil
}

func (s *FileSink) rotate(ctx context.Context) error {
	if err := errors.Join(s.file.Sync(), s.file.Close()); err != nil {
		s.file = nil
		return err
	}
	s.file = nil
	// Retention makes room before publishing the next archive.
	if err := s.makeArchiveRoom(); err != nil {
		return err
	}
	archive, err := s.nextArchive()
	if err != nil {
		return err
	}
	if err := os.Rename(s.opts.Path, archive); err != nil {
		return fmt.Errorf("publish rotated log: %w", err)
	}
	if s.compressed {
		if err := s.compress(ctx, archive); err != nil {
			return err
		}
	}
	return s.openActive()
}

func (s *FileSink) Write(ctx context.Context, record Record) error {
	if s.closed {
		return os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before writing log file: %w", err)
	}
	if len(record.Line) == 0 || len(record.Line) > MaxEventBytes || int64(len(record.Line)) > s.opts.MaxBytes ||
		!strings.HasSuffix(record.Line, "\n") || !json.Valid([]byte(record.Line)) {
		return errors.New("invalid bounded JSON-lines log event")
	}
	if s.file == nil {
		if err := s.recover(ctx); err != nil {
			return err
		}
		if err := s.openActive(); err != nil {
			return err
		}
	}
	if s.size+int64(len(record.Line)) > s.opts.MaxBytes {
		if err := s.rotate(ctx); err != nil {
			return err
		}
	}
	start := s.size
	n, err := io.WriteString(s.file, record.Line)
	s.size += int64(n)
	if err == nil && n != len(record.Line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		err = errors.Join(err, s.file.Truncate(start), s.file.Close())
		s.file = nil
	}
	return err
}

// Close syncs and closes the active file and releases the ownership lock.
// Subsequent calls do nothing.
func (s *FileSink) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if s.file != nil {
		err = errors.Join(s.file.Sync(), s.file.Close())
		s.file = nil
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
		s.lock = nil
	}
	return err
}
