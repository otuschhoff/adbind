package servicelog

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

const (
	readDirBatchSize         = 128
	compressedFileSlackBytes = 1 << 20
	snapshotRetryPause       = 25 * time.Millisecond
	maxSnapshotAttempts      = 3
)

type member struct {
	path            string
	key             string
	archiveSequence uint64 // Zero denotes an active file.
}

func (m member) isArchive() bool { return m.archiveSequence != 0 }

type cursor struct {
	member
	info   os.FileInfo
	bytes  int64
	digest [sha256.Size]byte
}

var errSnapshotChanged = errors.New("log family changed while being read")

func family(ctx context.Context, path string) (_ []member, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("before opening log family: %w", ctxErr)
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("%w: file family must be a canonical absolute path", ErrUnsafe)
	}
	dirPath := filepath.Dir(path)
	dir, err := openRead(dirPath, true)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	files, err := readFamily(ctx, dir, dirPath, base, prefix, ext)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("log family %s: %w", path, os.ErrNotExist)
	}
	result := make([]member, 0, len(files))
	for _, m := range files {
		result = append(result, m)
	}
	slices.SortFunc(result, func(a, b member) int { return strings.Compare(a.key, b.key) })
	return result, nil
}

func readFamily(ctx context.Context, dir *os.File, dirPath, base, prefix, ext string) (map[string]member, error) {
	files := make(map[string]member)
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("enumerate log family: %w", err)
		}
		entries, readErr := dir.ReadDir(readDirBatchSize)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("enumerate log family: %w", readErr)
		}
		for _, entry := range entries {
			if memberErr := collectMember(files, dirPath, entry.Name(), base, prefix, ext); memberErr != nil {
				return nil, memberErr
			}
		}
		if errors.Is(readErr, io.EOF) {
			return files, nil
		}
	}
}

func collectMember(files map[string]member, dirPath, name, base, prefix, ext string) error {
	m, ok := classifyMember(name, base, prefix, ext)
	if !ok {
		return nil
	}
	m.path = filepath.Join(dirPath, name)
	// A crash can leave both representations; gzip publication occurs
	// only after the complete source has been synced and compressed.
	old, exists := files[m.key]
	if !exists || strings.HasSuffix(m.path, ".gz") || !strings.HasSuffix(old.path, ".gz") {
		files[m.key] = m
	}
	if len(files) > MaxFiles {
		return fmt.Errorf("%w: too many files", ErrLimit)
	}
	return nil
}

func classifyMember(name, base, timestampPrefix, ext string) (member, bool) {
	if name == base {
		return member{key: "b:" + name}, true
	}
	if suffix, ok := strings.CutPrefix(name, base+"."); ok {
		number := strings.TrimSuffix(suffix, ".gz")
		n, err := strconv.ParseUint(number, 10, 64)
		if err != nil || n == 0 || fmt.Sprintf("%020d", n) != number {
			return member{}, false
		}
		return member{key: "a:" + number, archiveSequence: n}, true
	}
	stamp, ok := strings.CutPrefix(name, timestampPrefix)
	if !ok || !strings.HasSuffix(name, ext) {
		return member{}, false
	}
	stamp = strings.TrimSuffix(stamp, ext)
	const timestampLayout = "20060102-150405"
	if len(stamp) != len(timestampLayout) {
		return member{}, false
	}
	if _, err := time.Parse(timestampLayout, stamp); err != nil {
		return member{}, false
	}
	return member{key: "c:" + stamp}, true
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, fmt.Errorf("before reading log data: %w", err)
	}
	n, err := r.r.Read(p)
	switch err {
	case nil:
		return n, nil
	case io.EOF:
		return n, io.EOF
	default:
		return n, fmt.Errorf("read log data: %w", err)
	}
}

// scan hashes complete records, not JSON identities: equal legitimate events
// are never globally deduplicated. Prefix hashes bridge rename/compression and
// adoption of timestamped active files after a writer restart.
func scan(ctx context.Context, m member, previous []cursor, f filter, initial bool, history *tail) (_ cursor, _ int, _ []selected, err error) {
	file, err := openRead(m.path, false)
	if err != nil {
		return cursor{}, -1, nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return cursor{}, -1, nil, fmt.Errorf("inspect log family member: %w", err)
	}
	compressed := strings.HasSuffix(m.path, ".gz")
	inputLimit := int64(MaxFileBytes)
	if compressed {
		inputLimit += compressedFileSlackBytes
	}
	if info.Size() > inputLimit {
		return cursor{}, -1, nil, ErrLimit
	}
	c := cursor{member: m, info: info}
	exact, old, unchanged := priorMember(m, info, previous, compressed)
	if unchanged {
		c.bytes, c.digest = old.bytes, old.digest
		return c, exact, nil, nil
	}
	matched := -1
	if exact >= 0 && old.bytes == 0 {
		matched = exact
	}
	return scanMember(ctx, file, c, previous, f, initial, history, exact, matched, compressed)
}

func scanMember(ctx context.Context, file *os.File, c cursor, previous []cursor, f filter, initial bool, history *tail, exact, matched int, compressed bool) (_ cursor, _ int, _ []selected, err error) {
	var r io.Reader = file
	if compressed {
		gz, gzipErr := gzip.NewReader(file)
		if gzipErr != nil {
			return c, -1, nil, fmt.Errorf("%w: gzip header: %w", ErrCorrupt, gzipErr)
		}
		defer func() { err = errors.Join(err, gz.Close()) }()
		r = gz
	}
	reader := bufio.NewReaderSize(contextReader{ctx, io.LimitReader(r, MaxFileBytes+1)}, logging.MaxEventBytes)
	c, matched, pending, err := scanRecords(reader, c, previous, f, initial, history, exact, matched)
	if err != nil {
		return c, matched, nil, err
	}
	if exact >= 0 && matched < 0 {
		return c, matched, nil, fmt.Errorf("%w: file truncated or rewritten", ErrGap)
	}
	if !initial && matched < 0 && len(previous) > 0 {
		// Determine transfer provenance before buffering. A compressed prior
		// active file can exceed the tail cap without adding any new records.
		_, _, pending, err = scan(ctx, c.member, nil, f, false, history)
		if err != nil {
			return c, matched, nil, err
		}
	}
	return c, matched, pending, nil
}

func scanRecords(reader *bufio.Reader, c cursor, previous []cursor, f filter, initial bool, history *tail, exact, matched int) (cursor, int, []selected, error) {
	hash := sha256.New()
	state := recordScan{matched: matched}
	for {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, io.EOF) && (len(line) == 0 || !c.isArchive() && f.opts.Follow) {
			break
		}
		if readErr != nil {
			return c, state.matched, nil, scanReadError(readErr)
		}
		c.bytes += int64(len(line))
		if c.bytes > MaxFileBytes {
			return c, state.matched, nil, ErrLimit
		}
		_, _ = hash.Write(line)
		hash.Sum(c.digest[:0])
		e, size, decodeErr := decodeWithSize(line)
		if decodeErr != nil {
			return c, state.matched, nil, decodeErr
		}
		if err := state.accept(c, previous, exact, f, initial, history, selected{e, size}); err != nil {
			return c, state.matched, nil, err
		}
	}
	if c.bytes == 0 {
		hash.Sum(c.digest[:0])
	}
	return c, state.matched, state.pending, nil
}

func scanReadError(err error) error {
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: incomplete final record", ErrCorrupt)
	}
	return logRecordReadError(err)
}

type recordScan struct {
	matched      int
	pending      []selected
	pendingBytes int
}

func (s *recordScan) accept(c cursor, previous []cursor, exact int, f filter, initial bool, history *tail, record selected) error {
	if initial {
		if f.match(record.event) {
			return history.add(record.event, record.bytes)
		}
		return nil
	}
	if s.matched < 0 {
		var err error
		s.matched, err = matchPriorPrefix(c, previous, exact)
		if err != nil {
			return err
		}
		if s.matched >= 0 {
			s.pending, s.pendingBytes = nil, 0
			return nil
		}
	}
	if len(previous) > 0 && s.matched < 0 || !f.match(record.event) {
		return nil
	}
	if s.pendingBytes+record.bytes > MaxTailBytes {
		return fmt.Errorf("%w: follow backlog exceeds 8MiB", ErrLimit)
	}
	s.pending = append(s.pending, record)
	s.pendingBytes += record.bytes
	return nil
}

func priorMember(m member, info os.FileInfo, previous []cursor, compressed bool) (int, cursor, bool) {
	for i, old := range previous {
		same := os.SameFile(old.info, info)
		sameMember := old.key == m.key && (old.isArchive() || same)
		renamedActive := !old.isArchive() && !compressed && same
		if sameMember || renamedActive {
			return i, old, same && info.Size() == old.info.Size() && info.ModTime().Equal(old.info.ModTime())
		}
	}
	return -1, cursor{}, false
}

func matchPriorPrefix(current cursor, previous []cursor, exact int) (int, error) {
	matched := -1
	for i, old := range previous {
		eligible := i == exact || (exact < 0 && !old.isArchive())
		if !eligible || old.bytes != current.bytes || old.digest != current.digest {
			continue
		}
		if matched >= 0 {
			return matched, fmt.Errorf("%w: ambiguous identical file prefixes", ErrGap)
		}
		matched = i
	}
	return matched, nil
}

func logRecordReadError(err error) error {
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return fmt.Errorf("%w: event exceeds 64KiB", ErrCorrupt)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("read log record: %w", err)
	default:
		return fmt.Errorf("%w: read: %w", ErrCorrupt, err)
	}
}

func checkArchiveContinuity(files []member, previous []cursor) error {
	var priorSequence, currentSequence uint64
	for _, old := range previous {
		priorSequence = max(priorSequence, old.archiveSequence)
	}
	sequences := make(map[uint64]bool)
	for _, m := range files {
		if !m.isArchive() {
			continue
		}
		currentSequence = max(currentSequence, m.archiveSequence)
		sequences[m.archiveSequence] = true
	}
	if currentSequence < priorSequence {
		return fmt.Errorf("%w: archive sequence reset", ErrGap)
	}
	// Check boundedly: a huge sequence jump must not create a huge loop.
	if currentSequence-priorSequence > MaxFiles {
		return fmt.Errorf("%w: archive retention overtook follow", ErrGap)
	}
	for n := priorSequence; n < currentSequence; {
		n++
		if !sequences[n] {
			return fmt.Errorf("%w: archive sequence %d was lost", ErrGap, n)
		}
	}
	return nil
}

func snapshot(ctx context.Context, path string, f filter, previous []cursor, initial bool) ([]cursor, *tail, error) {
	files, err := family(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	history := &tail{lines: f.opts.Lines}
	if !initial {
		if continuityErr := checkArchiveContinuity(files, previous); continuityErr != nil {
			return nil, nil, continuityErr
		}
		history.lines = MaxTailBytes
		history.strict = true
	}
	next := make([]cursor, 0, len(files))
	seen := make([]bool, len(previous))
	for _, m := range files {
		c, scanErr := reconcileMember(ctx, m, f, previous, seen, initial, history)
		if scanErr != nil {
			return nil, nil, scanErr
		}
		next = append(next, c)
	}
	for i, old := range previous {
		if !seen[i] && !old.isArchive() && old.bytes != 0 {
			return nil, nil, fmt.Errorf("%w: previous active file disappeared before it could be reconciled", ErrGap)
		}
	}
	after, err := family(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Equal(after, files) {
		return nil, nil, errSnapshotChanged
	}
	return next, history, nil
}

func reconcileMember(ctx context.Context, m member, f filter, previous []cursor, seen []bool, initial bool, history *tail) (cursor, error) {
	available := make([]cursor, 0, len(previous))
	indices := make([]int, 0, len(previous))
	for i, old := range previous {
		if !seen[i] {
			available = append(available, old)
			indices = append(indices, i)
		}
	}
	c, matched, pending, err := scan(ctx, m, available, f, initial, history)
	if err != nil {
		return cursor{}, fmt.Errorf("read %s: %w", m.path, err)
	}
	if matched >= 0 {
		seen[indices[matched]] = true
	}
	for _, e := range pending {
		if err := history.add(e.event, e.bytes); err != nil {
			return cursor{}, err
		}
	}
	return c, nil
}

// A writer may rename/remove between enumeration and open. Never emit from a
// partial attempt, and never retry an error from the consumer.
func emitSnapshot(ctx context.Context, path string, f filter, previous []cursor, initial bool, emit func(logging.Event) error) ([]cursor, error) {
	for attempt := 1; ; attempt++ {
		next, history, err := snapshot(ctx, path, f, previous, initial)
		if err == nil {
			if emitErr := history.emit(ctx, emit); emitErr != nil {
				return nil, emitErr
			}
			return next, nil
		}
		if !retrySnapshot(err, f.opts.Follow) {
			return nil, err
		}
		if pauseErr := pause(ctx, snapshotRetryPause); pauseErr != nil {
			return nil, pauseErr
		}
		if attempt == maxSnapshotAttempts {
			if errors.Is(err, errSnapshotChanged) {
				return nil, errors.Join(ErrGap, err)
			}
			return nil, err
		}
	}
}

func retrySnapshot(err error, follow bool) bool {
	return errors.Is(err, errSnapshotChanged) || (follow && (errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrGap)))
}

func queryFiles(ctx context.Context, path string, f filter, emit func(logging.Event) error) error {
	var previous []cursor
	initial := true
	for {
		next, err := emitSnapshot(ctx, path, f, previous, initial, emit)
		if err != nil {
			return err
		}
		if !f.opts.Follow {
			return nil
		}
		previous, initial = next, false
		if err := pause(ctx, pollInterval); err != nil {
			return err
		}
	}
}

func pause(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("wait for log changes: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}
