package logging

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Logger owns its configured destinations. A nil logger disables diagnostics
// without opening a destination; application composition roots supply a logger.
type Logger struct {
	mu               sync.Mutex
	infoLog          *log.Logger
	warnLog          *log.Logger
	errorLog         *log.Logger
	debugLog         *log.Logger
	dispatcher       *Dispatcher
	legacy           legacyOutput
	mirrorFilePath   string
	useJournal       bool
	useStdout        bool
	useFile          bool
	journalEnabled   bool
	journalConnected bool
	debugEnabled     bool
	shutdownTimeout  time.Duration
}

// Severity levels understood by systemd journal
type Severity int

// Options configures logger initialization behavior.
type Options struct {
	Debug           bool
	MirrorFilePath  string
	AutoSuffixFile  bool
	File            *FileOptions
	Syslog          *SyslogOptions
	EventLog        *EventLogOptions
	Structured      *DispatcherOptions
	DisableConsole  bool
	NativeLocal     bool
	ShutdownTimeout time.Duration
}

// These severities use syslog priority values, where lower values are more urgent.
const (
	SevDebug Severity = 7
	SevInfo  Severity = 6
	SevWarn  Severity = 4
	SevError Severity = 3
	SevCrit  Severity = 2
	SevAlert Severity = 1
	SevEmerg Severity = 0

	defaultShutdownTimeout = 2 * time.Second
	maxShutdownTimeout     = 30 * time.Second
)

// NewLogger creates a new logger instance.
// It detects whether running under systemd and configures output accordingly.
// debugFlag enables debug-level logging.
func NewLogger(debugFlag bool) (*Logger, error) {
	return NewLoggerWithOptions(Options{Debug: debugFlag})
}

// NewStartupLogger opens the default platform outputs for one command.
// The command owns the returned logger and must close it before exiting.
func NewStartupLogger(debug bool) *Logger {
	logger, err := NewLogger(debug)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize logger: %v\n", err)
		return nil
	}
	return logger
}

// DrainStartup closes a command-owned logger and reports any drain failure to stderr.
func (l *Logger) DrainStartup() {
	if err := l.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to drain logger: %v\n", err)
	}
}

// NewLoggerWithOptions creates a new logger instance with advanced options.
func NewLoggerWithOptions(opts Options) (*Logger, error) {
	return newLoggerWithEnvironment(opts, isRunningUnderSystemd(), isJournalAvailable())
}

func newLoggerWithEnvironment(opts Options, underSystemd, journalAvailable bool) (*Logger, error) {
	if err := validateLoggingOptions(opts); err != nil {
		return nil, err
	}
	l := &Logger{
		debugEnabled: opts.Debug,
	}
	if opts.ShutdownTimeout < 0 || opts.ShutdownTimeout > maxShutdownTimeout {
		return nil, errors.New("logging shutdown timeout must be between zero and 30 seconds")
	}

	// Configuration logic:
	// - If under systemd: journal-only (no stdout)
	// - If journal available: dual output (stdout + journal)
	// - Otherwise: stdout only
	l.useStdout = !underSystemd && !opts.DisableConsole
	l.useJournal = underSystemd || journalAvailable
	l.journalEnabled = l.useJournal
	l.journalConnected = l.useJournal

	fileOptions, _, err := resolveFileOptions(opts)
	if err != nil {
		return nil, err
	}
	if opts.Structured != nil || fileOptions != nil || opts.Syslog != nil || opts.EventLog != nil || opts.DisableConsole || runtime.GOOS == "windows" {
		if err := l.configureDispatcher(opts, fileOptions); err != nil {
			return nil, err
		}
	}
	l.initLogWriters()
	l.shutdownTimeout = opts.ShutdownTimeout
	if l.shutdownTimeout == 0 {
		l.shutdownTimeout = defaultShutdownTimeout
	}
	if err := l.warnPlaintextSyslog(opts.Syslog); err != nil {
		return nil, errors.Join(err, l.Close())
	}
	return l, nil
}

func (l *Logger) warnPlaintextSyslog(opts *SyslogOptions) error {
	if opts == nil || (opts.Transport != "" && opts.Transport != "tcp") {
		return nil
	}
	return l.Emit(Event{
		ID: EventSink, Severity: SevWarn, Component: "logging", Endpoint: opts.Address,
		ErrorCode: "plaintext_syslog", Message: "TCP syslog provides neither encryption nor collector authentication; select verified TLS for sensitive deployments",
	})
}

func resolveFileOptions(opts Options) (*FileOptions, bool, error) {
	path := strings.TrimSpace(opts.MirrorFilePath)
	if opts.File != nil {
		if path != "" {
			return nil, false, errors.New("choose either File or MirrorFilePath logging options")
		}
		options := *opts.File
		return &options, true, nil
	}
	if path == "" {
		return nil, false, nil
	}
	familyPath := ""
	if opts.AutoSuffixFile {
		familyPath = path
		path = TimestampedPath(path, time.Now().UTC())
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, false, fmt.Errorf("resolve active mirror log path: %w", err)
	}
	if familyPath != "" {
		familyPath, err = filepath.Abs(familyPath)
		if err != nil {
			return nil, false, fmt.Errorf("resolve mirror log family path: %w", err)
		}
	}
	return &FileOptions{Path: path, FamilyPath: familyPath}, true, nil
}

func (l *Logger) configureDispatcher(opts Options, fileOptions *FileOptions) error {
	policy := DispatcherOptions{}
	if opts.Structured != nil {
		policy = *opts.Structured
	}
	if policy.Emergency == nil {
		policy.Emergency = func(event Event) {
			fmt.Fprintf(os.Stderr, "adbind logging emergency: event=%d sink=%s code=%s\n", event.ID, safeCode(event.Endpoint), safeCode(event.ErrorCode))
		}
	}
	specs, err := l.openSinkSpecs(opts, fileOptions)
	if err != nil {
		return closeSinkSpecs(specs, err)
	}
	// Disabling the only default output is a valid silent logger. Explicit
	// dispatcher policies still require sinks and retain their validation.
	if len(specs) == 0 && opts.Structured == nil {
		return nil
	}
	dispatcher, err := NewDispatcher(policy, specs...)
	if err != nil {
		return closeSinkSpecs(specs, err)
	}
	l.dispatcher = dispatcher
	return nil
}

func closeSinkSpecs(specs []SinkSpec, cause error) error {
	for _, spec := range specs {
		cause = errors.Join(cause, spec.Sink.Close())
	}
	return cause
}

func (l *Logger) openSinkSpecs(opts Options, fileOptions *FileOptions) ([]SinkSpec, error) {
	var specs []SinkSpec
	if l.useStdout && !opts.DisableConsole {
		specs = append(specs, SinkSpec{Name: "console", Local: opts.NativeLocal, Sink: consoleSink{}})
	}
	if l.useJournal {
		specs = append(specs, SinkSpec{Name: "journal", Local: true, Sink: journalSink{}})
	}
	if fileOptions != nil {
		file, err := OpenFileSink(*fileOptions)
		if err != nil {
			return specs, err
		}
		specs = append(specs, SinkSpec{Name: "file", Local: true, Sink: file})
		l.mirrorFilePath, l.useFile = fileOptions.Path, true
	}
	if opts.EventLog != nil {
		sink, err := NewEventLogSink(*opts.EventLog)
		if err != nil {
			return specs, err
		}
		specs = append(specs, SinkSpec{Name: "eventlog", Local: true, Sink: sink})
	}
	if opts.Syslog != nil {
		sink, err := NewSyslogSink(*opts.Syslog)
		if err != nil {
			return specs, err
		}
		specs = append(specs, SinkSpec{Name: "syslog", Sink: sink})
	}
	return specs, nil
}

func (l *Logger) initLogWriters() {
	flags := log.LstdFlags
	if l.dispatcher != nil {
		flags = 0
	}
	l.infoLog = log.New(l.newWriter(SevInfo), "", flags)
	l.warnLog = log.New(l.newWriter(SevWarn), "", flags)
	l.errorLog = log.New(l.newWriter(SevError), "", flags)
	l.debugLog = log.New(l.newWriter(SevDebug), "", flags)
}

func withTimestampSuffix(path string, ts time.Time) string {
	return TimestampedPath(path, ts)
}

// TimestampedPath inserts a date and time suffix before the final extension
// (or appends it when there is none), using ts's own time zone.
func TimestampedPath(path string, ts time.Time) string {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	suffix := ts.Format("20060102-150405")
	if ext == "" {
		return base + "-" + suffix
	}
	return base + "-" + suffix + ext
}

// newWriter creates a writer that handles both journal and stdout output
func (l *Logger) newWriter(severity Severity) io.Writer {
	return &multiWriter{
		logger:   l,
		severity: severity,
	}
}

// Info logs an info-level message
func (l *Logger) Info(msg string) {
	if l != nil {
		l.infoLog.Println(msg)
	}
}

// Infof logs a formatted info-level message
func (l *Logger) Infof(format string, args ...any) {
	if l != nil {
		l.infoLog.Printf(format, args...)
	}
}

// Warn logs a warn-level message
func (l *Logger) Warn(msg string) {
	if l != nil {
		l.warnLog.Println(msg)
	}
}

// Warnf logs a formatted warn-level message
func (l *Logger) Warnf(format string, args ...any) {
	if l != nil {
		l.warnLog.Printf(format, args...)
	}
}

// Error logs an error-level message
func (l *Logger) Error(msg string) {
	if l != nil {
		l.errorLog.Println(msg)
	}
}

// Errorf logs a formatted error-level message
func (l *Logger) Errorf(format string, args ...any) {
	if l != nil {
		l.errorLog.Printf(format, args...)
	}
}

// Debug logs a debug-level message (only if debug is enabled)
func (l *Logger) Debug(msg string) {
	if l != nil && l.debugEnabled {
		l.debugLog.Println(msg)
	}
}

// Debugf logs a formatted debug-level message (only if debug is enabled)
func (l *Logger) Debugf(format string, args ...any) {
	if l != nil && l.debugEnabled {
		l.debugLog.Printf(format, args...)
	}
}

// multiWriter implements io.Writer and writes to both stdout and journal as needed
type multiWriter struct {
	logger   *Logger
	severity Severity
}

func (mw *multiWriter) Write(p []byte) (int, error) {
	record, err := EncodeEvent(Event{ID: EventLegacy, Severity: mw.severity, Component: "legacy", Message: strings.TrimSuffix(string(p), "\n")})
	if err != nil {
		return 0, err
	}
	if mw.logger.dispatcher != nil {
		err := mw.logger.dispatcher.Emit(record.Event)
		return len(p), err
	}
	if err := mw.logger.writeLegacy(record.Event.Message, mw.severity); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (l *Logger) writeLegacy(msg string, severity Severity) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.legacy.write(msg, severity, l.useStdout, l.journalEnabled && l.journalConnected)
}

// Close closes the logger and releases resources
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.shutdownTimeout)
	defer cancel()
	return l.CloseContext(ctx)
}

// CloseContext stops structured dispatch and waits for workers to drain
// within ctx's budget. It does nothing for a legacy logger.
func (l *Logger) CloseContext(ctx context.Context) error {
	if l.dispatcher != nil {
		return l.dispatcher.Close(ctx)
	}
	return nil
}

// Health reports the current state of configured outputs without writing a probe.
func (l *Logger) Health() Health {
	if l.dispatcher != nil {
		return l.dispatcher.Snapshot()
	}
	return l.legacy.snapshot(l.useStdout, l.journalEnabled && l.journalConnected)
}

// SetGeneration updates structured logging after a successful configuration
// publication. Legacy loggers have no structured dispatcher metadata to update.
func (l *Logger) SetGeneration(generation uint64) error {
	if l.dispatcher == nil {
		return nil
	}
	return l.dispatcher.SetGeneration(generation)
}

// Emit ignores debug events when debug logging is disabled. Otherwise it
// queues the event for structured dispatch or writes its JSON to legacy outputs.
func (l *Logger) Emit(event Event) error {
	if l == nil || event.Severity == SevDebug && !l.debugEnabled {
		return nil
	}
	if l.dispatcher != nil {
		return l.dispatcher.Emit(event)
	}
	record, err := EncodeEvent(event)
	if err != nil {
		return err
	}
	return l.writeLegacy(strings.TrimSuffix(record.Line, "\n"), event.Severity)
}

type consoleSink struct{}

func (consoleSink) Write(ctx context.Context, record Record) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before writing console log: %w", err)
	}
	return writeLogLine(os.Stdout, record.Line)
}
func (consoleSink) Close() error { return nil }

type journalSink struct{}

func (journalSink) Write(ctx context.Context, record Record) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before writing journal log: %w", err)
	}
	return sendJournal(strings.TrimSuffix(record.Line, "\n"), record.Event.Severity)
}
func (journalSink) Close() error { return nil }

// MirrorFilePath returns the active mirror log file path if configured.
func (l *Logger) MirrorFilePath() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.mirrorFilePath
}
