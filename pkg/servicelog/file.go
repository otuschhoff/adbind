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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

type member struct {
	path    string
	key     string
	archive bool
}

type cursor struct {
	member
	info   os.FileInfo
	bytes  int64
	digest [32]byte
}

var errSnapshotChanged = errors.New("log family changed while being read")

func family(ctx context.Context, path string) (_ []member, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("before opening log family: %w", ctxErr)
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("%w: file family must be a canonical absolute path", ErrUnsafe)
	}
	dir, err := openRead(filepath.Dir(path), true)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	files := make(map[string]member)
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("enumerate log family: %w", err)
		}
		entries, readErr := dir.ReadDir(128)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("enumerate log family: %w", readErr)
		}
		for _, entry := range entries {
			name := entry.Name()
			m := member{path: filepath.Join(filepath.Dir(path), name)}
			switch {
			case name == base:
				m.key = "b:" + name
			case strings.HasPrefix(name, base+"."):
				number := strings.TrimSuffix(strings.TrimPrefix(name, base+"."), ".gz")
				n, parseErr := strconv.ParseUint(number, 10, 64)
				if parseErr != nil || n == 0 || fmt.Sprintf("%020d", n) != number {
					continue
				}
				m.key, m.archive = "a:"+number, true
			case strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ext):
				stamp := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ext)
				if len(stamp) != 15 {
					continue
				}
				if _, err := time.Parse("20060102-150405", stamp); err != nil {
					continue
				}
				m.key = "c:" + stamp
			default:
				continue
			}
			// A crash can leave both representations; gzip publication occurs
			// only after the complete source has been synced and compressed.
			old, exists := files[m.key]
			if !exists || strings.HasSuffix(m.path, ".gz") || !strings.HasSuffix(old.path, ".gz") {
				files[m.key] = m
			}
			if len(files) > MaxFiles {
				return nil, fmt.Errorf("%w: too many files", ErrLimit)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("log family %s: %w", path, os.ErrNotExist)
	}
	result := make([]member, 0, len(files))
	for _, m := range files {
		result = append(result, m)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].key < result[j].key })
	return result, nil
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
func scan(ctx context.Context, m member, previous []cursor, f filter, initial bool, history *tail) (_ cursor, matched int, pending []selected, err error) {
	matched = -1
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
		inputLimit += 1 << 20
	}
	if info.Size() > inputLimit {
		return cursor{}, -1, nil, ErrLimit
	}
	c := cursor{member: m, info: info}
	exact := -1
	for i, old := range previous {
		same := os.SameFile(old.info, info)
		sameMember := old.key == m.key && (old.archive || same)
		renamedActive := !old.archive && !compressed && same
		if !sameMember && !renamedActive {
			continue
		}
		exact = i
		if same && info.Size() == old.info.Size() && info.ModTime().Equal(old.info.ModTime()) {
			c.bytes, c.digest = old.bytes, old.digest
			return c, exact, nil, nil
		}
		if old.bytes == 0 {
			matched = exact
		}
		break
	}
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
	hash := sha256.New()
	pendingBytes := 0
	for {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, io.EOF) {
			if len(line) > 0 && (m.archive || !f.opts.Follow) {
				return c, matched, nil, fmt.Errorf("%w: incomplete final record", ErrCorrupt)
			}
			break
		}
		if readErr != nil {
			if errors.Is(readErr, bufio.ErrBufferFull) {
				return c, matched, nil, fmt.Errorf("%w: event exceeds 64KiB", ErrCorrupt)
			}
			if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) {
				return c, matched, nil, fmt.Errorf("read log record: %w", readErr)
			}
			return c, matched, nil, fmt.Errorf("%w: read: %w", ErrCorrupt, readErr)
		}
		c.bytes += int64(len(line))
		if c.bytes > MaxFileBytes {
			return c, matched, nil, ErrLimit
		}
		_, _ = hash.Write(line)
		copy(c.digest[:], hash.Sum(nil))
		e, decodeErr := decode(line)
		if decodeErr != nil {
			return c, matched, nil, decodeErr
		}
		size := eventBytes(e)
		if initial {
			if f.match(e) {
				if historyErr := history.add(e, size); historyErr != nil {
					return c, matched, nil, historyErr
				}
			}
			continue
		}
		if matched < 0 {
			for i, old := range previous {
				if (exact < 0 && !old.archive || i == exact) && old.bytes == c.bytes && old.digest == c.digest {
					if matched >= 0 {
						return c, matched, nil, fmt.Errorf("%w: ambiguous identical file prefixes", ErrGap)
					}
					matched = i
				}
			}
			if matched >= 0 {
				pending, pendingBytes = nil, 0
				continue
			}
		}
		if len(previous) > 0 && matched < 0 {
			continue
		}
		if f.match(e) {
			if pendingBytes+size > MaxTailBytes {
				return c, matched, nil, fmt.Errorf("%w: follow backlog exceeds 8MiB", ErrLimit)
			}
			pending = append(pending, selected{e, size})
			pendingBytes += size
		}
	}
	if c.bytes == 0 {
		copy(c.digest[:], hash.Sum(nil))
	}
	if exact >= 0 && matched < 0 {
		return c, matched, nil, fmt.Errorf("%w: file truncated or rewritten", ErrGap)
	}
	if !initial && matched < 0 && len(previous) > 0 {
		// Determine transfer provenance before buffering. A compressed prior
		// active file can exceed the tail cap without adding any new records.
		_, _, pending, err = scan(ctx, m, nil, f, false, history)
		if err != nil {
			return c, matched, nil, err
		}
	}
	return c, matched, pending, nil
}

func snapshot(ctx context.Context, path string, f filter, previous []cursor, initial bool) ([]cursor, *tail, error) {
	files, err := family(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	if !initial {
		var priorSequence, currentSequence uint64
		sequences := make(map[uint64]bool)
		for _, old := range previous {
			if old.archive {
				n, _ := strconv.ParseUint(strings.TrimPrefix(old.key, "a:"), 10, 64)
				priorSequence = max(priorSequence, n)
			}
		}
		for _, m := range files {
			if m.archive {
				n, _ := strconv.ParseUint(strings.TrimPrefix(m.key, "a:"), 10, 64)
				currentSequence = max(currentSequence, n)
				sequences[n] = true
			}
		}
		if currentSequence < priorSequence {
			return nil, nil, fmt.Errorf("%w: archive sequence reset", ErrGap)
		}
		// Check boundedly: a huge sequence jump must not create a huge loop.
		if currentSequence-priorSequence > MaxFiles {
			return nil, nil, fmt.Errorf("%w: archive retention overtook follow", ErrGap)
		}
		for n := priorSequence; n < currentSequence; {
			n++
			if !sequences[n] {
				return nil, nil, fmt.Errorf("%w: archive sequence %d was lost", ErrGap, n)
			}
		}
	}
	history := &tail{lines: f.opts.Lines}
	if !initial {
		history.lines = MaxTailBytes
		history.strict = true
	}
	next := make([]cursor, 0, len(files))
	seen := make([]bool, len(previous))
	for _, m := range files {
		available := make([]cursor, 0, len(previous))
		indices := make([]int, 0, len(previous))
		for i, old := range previous {
			if !seen[i] {
				available = append(available, old)
				indices = append(indices, i)
			}
		}
		c, matched, pending, scanErr := scan(ctx, m, available, f, initial, history)
		if scanErr != nil {
			return nil, nil, fmt.Errorf("read %s: %w", m.path, scanErr)
		}
		next = append(next, c)
		if matched >= 0 {
			seen[indices[matched]] = true
		}
		for _, e := range pending {
			if historyErr := history.add(e.event, e.bytes); historyErr != nil {
				return nil, nil, historyErr
			}
		}
	}
	for i, old := range previous {
		if !seen[i] && !old.archive && old.bytes != 0 {
			return nil, nil, fmt.Errorf("%w: previous active file disappeared before it could be reconciled", ErrGap)
		}
	}
	after, err := family(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	if len(after) != len(files) {
		return nil, nil, errSnapshotChanged
	}
	for i := range files {
		if after[i] != files[i] {
			return nil, nil, errSnapshotChanged
		}
	}
	return next, history, nil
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
		if !errors.Is(err, errSnapshotChanged) && (!f.opts.Follow || !errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrGap)) {
			return nil, err
		}
		if pauseErr := pause(ctx, 25*time.Millisecond); pauseErr != nil {
			return nil, pauseErr
		}
		if attempt == 3 {
			if errors.Is(err, errSnapshotChanged) {
				return nil, errors.Join(ErrGap, err)
			}
			return nil, err
		}
	}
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
