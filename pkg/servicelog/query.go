// Package servicelog provides read-only, bounded local structured-log queries.
package servicelog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/pkg/logging"
)

const (
	// DefaultLines is the CLI default number of history records to request.
	DefaultLines = 100
	// MaxTailBytes limits the retained tail buffer for one query.
	MaxTailBytes = 8 << 20
	// MaxFiles limits retained files examined across rotations.
	MaxFiles = 1002
	// MaxFileBytes limits the input read from an individual log file.
	MaxFileBytes = 1 << 30
	pollInterval = 250 * time.Millisecond
)

var (
	// ErrCorrupt reports malformed structured-log data.
	ErrCorrupt = errors.New("corrupt structured log")
	// ErrLimit reports a configured log-query resource bound violation.
	ErrLimit = errors.New("log query resource limit exceeded")
	// ErrGap reports missing records in a source’s retention or sequence.
	ErrGap = errors.New("log retention or continuity gap")
	// ErrUnsafe reports a log path outside the accepted local roots.
	ErrUnsafe = errors.New("unsafe log path")
	// ErrUnsupported reports that the requested backend is unavailable on this platform.
	ErrUnsupported = errors.New("log source unsupported on this platform")
)

// Source selects a local structured-log backend and its platform-specific location.
type Source struct {
	Kind        string
	Path        string
	EventSource string
}

// Options uses Lines=0 for no history (including when Follow is true).
// Callers wanting the CLI default must set Lines to DefaultLines.
// Priority is an inclusive syslog threshold (0..priority) or range (a..b).
// Since/Until accept RFC3339Nano or a positive Go duration followed by " ago".
type Options struct {
	Lines     int
	Follow    bool
	Since     string
	Until     string
	Priority  string
	Component string
	EventID   uint32
	Grep      string
}

type filter struct {
	opts         Options
	since, until time.Time
	low, high    int
	re           *regexp.Regexp
}

// ValidateOptions verifies query filters and resolves relative times against now.
func ValidateOptions(opts Options, now time.Time) error {
	_, err := compile(opts, now)
	return err
}

const (
	maxComponentFilterLen = 128
	maxGrepPatternBytes   = 4096
	maxPriorityRangeParts = 2
)

func compile(opts Options, now time.Time) (filter, error) {
	f := filter{opts: opts, high: int(logging.SevDebug)}
	if opts.Lines < 0 || opts.Lines > MaxTailBytes {
		return f, fmt.Errorf("%w: invalid line count", ErrLimit)
	}
	var err error
	if f.since, err = parseTime(opts.Since, now); err != nil {
		return f, fmt.Errorf("since: %w", err)
	}
	if f.until, err = parseTime(opts.Until, now); err != nil {
		return f, fmt.Errorf("until: %w", err)
	}
	if !f.since.IsZero() && !f.until.IsZero() && f.until.Before(f.since) {
		return f, errors.New("until precedes since")
	}
	if len(opts.Component) > maxComponentFilterLen || !utf8.ValidString(opts.Component) {
		return f, errors.New("invalid component filter")
	}
	if priorityErr := f.setPriorityRange(opts.Priority); priorityErr != nil {
		return f, priorityErr
	}
	if len(opts.Grep) > maxGrepPatternBytes {
		return f, errors.New("regular expression exceeds 4096 bytes")
	}
	if opts.Grep != "" {
		f.re, err = regexp.Compile(opts.Grep)
		if err != nil {
			return f, fmt.Errorf("grep: %w", err)
		}
	}
	return f, nil
}

func (f *filter) setPriorityRange(value string) error {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, "..")
	if len(parts) > maxPriorityRangeParts {
		return errors.New("invalid priority range")
	}
	high, err := priority(parts[len(parts)-1])
	f.high = high
	if err != nil || len(parts) == 1 {
		return err
	}
	f.low, err = priority(parts[0])
	if err != nil {
		return err
	}
	if f.low > f.high {
		return errors.New("reversed priority range")
	}
	return nil
}

func parseTime(value string, now time.Time) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	if duration, ok := strings.CutSuffix(value, " ago"); ok {
		d, err := time.ParseDuration(duration)
		if err != nil || d <= 0 {
			return time.Time{}, errors.New("relative time requires a positive duration, for example 10m ago")
		}
		return now.Add(-d).UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, errors.New("time requires RFC3339 or a positive duration followed by ' ago'")
	}
	return t.UTC(), nil
}

func priority(value string) (int, error) {
	const syslogPriorityNotice = 5
	names := map[string]int{
		"emerg":         int(logging.SevEmerg),
		"panic":         int(logging.SevEmerg),
		"alert":         int(logging.SevAlert),
		"crit":          int(logging.SevCrit),
		"critical":      int(logging.SevCrit),
		"err":           int(logging.SevError),
		"error":         int(logging.SevError),
		"warning":       int(logging.SevWarn),
		"warn":          int(logging.SevWarn),
		"notice":        syslogPriorityNotice,
		"info":          int(logging.SevInfo),
		"informational": int(logging.SevInfo),
		"debug":         int(logging.SevDebug),
	}
	if p, ok := names[strings.ToLower(value)]; ok {
		return p, nil
	}
	if len(value) == 1 {
		if p, err := strconv.Atoi(value); err == nil && p >= int(logging.SevEmerg) && p <= int(logging.SevDebug) {
			return p, nil
		}
	}
	return 0, fmt.Errorf("invalid syslog priority %q", value)
}

func (f filter) match(e logging.Event) bool {
	return (f.since.IsZero() || !e.Timestamp.Before(f.since)) &&
		(f.until.IsZero() || !e.Timestamp.After(f.until)) &&
		int(e.Severity) >= f.low && int(e.Severity) <= f.high &&
		(f.opts.Component == "" || e.Component == f.opts.Component) &&
		(f.opts.EventID == 0 || e.ID == f.opts.EventID) &&
		(f.re == nil || f.re.MatchString(e.Message))
}

func decode(data []byte) (logging.Event, error) {
	var e logging.Event
	if len(data) > logging.MaxEventBytes || !utf8.Valid(data) {
		return e, fmt.Errorf("%w: oversized or non-UTF8 event", ErrCorrupt)
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("%w: invalid JSON: %w", ErrCorrupt, err)
	}
	if e.SchemaVersion != 1 || e.Timestamp.IsZero() || e.ID == 0 ||
		e.Severity < 0 || e.Severity > 7 || e.Duration < 0 || e.OriginalBytes < 0 {
		return e, fmt.Errorf("%w: invalid event schema", ErrCorrupt)
	}
	// The writer's shared encoder is also the redaction boundary. It leaves
	// valid writer-produced fields intact, including truncation/loss metadata.
	record, err := logging.EncodeEvent(e)
	if err != nil {
		return e, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return record.Event, nil
}

func eventBytes(e logging.Event) int {
	// Count the complete redacted output schema, including JSON escaping,
	// rather than trusting a potentially sparse input JSON representation.
	r, err := logging.EncodeEvent(e)
	if err != nil {
		// All callers have already passed decode's shared encoder validation.
		return logging.MaxEventBytes
	}
	return len(r.Line)
}

// Query validates and reads a bounded log source, passing each matching event to emit.
func Query(ctx context.Context, source Source, opts Options, emit func(logging.Event) error) error {
	if ctx == nil || emit == nil {
		return errors.New("log query requires a context and callback")
	}
	f, err := compile(opts, time.Now())
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before querying service logs: %w", err)
	}
	switch source.Kind {
	case "file":
		return queryFiles(ctx, source.Path, f, emit)
	case "eventlog":
		return queryEventLog(ctx, source.EventSource, f, emit)
	default:
		return errors.New("log source must be explicitly file or eventlog")
	}
}

type selected struct {
	event logging.Event
	bytes int
}

type tail struct {
	items  []selected
	head   int
	bytes  int
	lines  int
	total  int64
	strict bool
}

func (t *tail) add(e logging.Event, size int) error {
	if t.lines == 0 {
		return nil
	}
	t.total++
	if len(t.items)-t.head == t.lines {
		t.bytes -= t.items[t.head].bytes
		t.items[t.head] = selected{}
		t.head++
	}
	if size > MaxTailBytes-t.bytes {
		if t.strict || size > MaxTailBytes {
			return fmt.Errorf("%w: selected tail exceeds %d bytes; request fewer lines", ErrLimit, MaxTailBytes)
		}
		// Intermediate tails may be too large even though the final tail fits.
		// Keep only a bounded suffix, and refuse output if any byte-evicted
		// record still belongs to the final requested line window.
		for size > MaxTailBytes-t.bytes {
			t.bytes -= t.items[t.head].bytes
			t.items[t.head] = selected{}
			t.head++
		}
	}
	t.items = append(t.items, selected{e, size})
	t.bytes += size
	if t.head > 1024 && t.head*2 > len(t.items) {
		t.items = append([]selected(nil), t.items[t.head:]...)
		t.head = 0
	}
	return nil
}

func (t *tail) emit(ctx context.Context, emit func(logging.Event) error) error {
	if int64(len(t.items)-t.head) < min(t.total, int64(t.lines)) {
		return fmt.Errorf("%w: selected tail exceeds %d bytes; request fewer lines", ErrLimit, MaxTailBytes)
	}
	for _, item := range t.items[t.head:] {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("emit selected log tail: %w", err)
		}
		if err := emit(item.event); err != nil {
			return err
		}
	}
	return nil
}
