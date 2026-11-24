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

// Logger wraps logging to both stdout and systemd journal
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

var defaultState struct {
	mu     sync.Mutex
	logger *Logger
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
)

// Init initializes the global logger. Should be called early in main().
// debugFlag enables debug-level logging.
func Init(debugFlag bool) error {
	return InitWithOptions(Options{Debug: debugFlag})
}

// InitWithOptions initializes the global logger with advanced options.
func InitWithOptions(opts Options) error {
	defaultState.mu.Lock()
	defer defaultState.mu.Unlock()
	if defaultState.logger != nil {
		return errors.New("logger already initialized; configure logging before first use")
	}
	logger, err := NewLoggerWithOptions(opts)
	if err != nil {
		return err
	}
	defaultState.logger = logger
	return nil
}

// NewLogger creates a new logger instance.
// It detects whether running under systemd and configures output accordingly.
// debugFlag enables debug-level logging.
func NewLogger(debugFlag bool) (*Logger, error) {
	return NewLoggerWithOptions(Options{Debug: debugFlag})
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
	if opts.ShutdownTimeout < 0 || opts.ShutdownTimeout > 30*time.Second {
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

	fileOptions, err := resolveFileOptions(opts)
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
		l.shutdownTimeout = 2 * time.Second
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

func resolveFileOptions(opts Options) (*FileOptions, error) {
	path := strings.TrimSpace(opts.MirrorFilePath)
	if opts.File != nil {
		if path != "" {
			return nil, errors.New("choose either File or MirrorFilePath logging options")
		}
		options := *opts.File
		return &options, nil
	}
	if path == "" {
		return nil, nil
	}
	familyPath := ""
	if opts.AutoSuffixFile {
		familyPath = path
		path = withTimestampSuffix(path, time.Now().UTC())
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve active mirror log path: %w", err)
	}
	if familyPath != "" {
		familyPath, err = filepath.Abs(familyPath)
		if err != nil {
			return nil, fmt.Errorf("resolve mirror log family path: %w", err)
		}
	}
	return &FileOptions{Path: path, FamilyPath: familyPath}, nil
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
	l.infoLog.Println(msg)
}

// Infof logs a formatted info-level message
func (l *Logger) Infof(format string, args ...interface{}) {
	l.infoLog.Printf(format, args...)
}

// Warn logs a warn-level message
func (l *Logger) Warn(msg string) {
	l.warnLog.Println(msg)
}

// Warnf logs a formatted warn-level message
func (l *Logger) Warnf(format string, args ...interface{}) {
	l.warnLog.Printf(format, args...)
}

// Error logs an error-level message
func (l *Logger) Error(msg string) {
	l.errorLog.Println(msg)
}

// Errorf logs a formatted error-level message
func (l *Logger) Errorf(format string, args ...interface{}) {
	l.errorLog.Printf(format, args...)
}

// Debug logs a debug-level message (only if debug is enabled)
func (l *Logger) Debug(msg string) {
	if l.debugEnabled {
		l.debugLog.Println(msg)
	}
}

// Debugf logs a formatted debug-level message (only if debug is enabled)
func (l *Logger) Debugf(format string, args ...interface{}) {
	if l.debugEnabled {
		l.debugLog.Printf(format, args...)
	}
}

// BindDefault routes legacy package diagnostics through an explicitly owned
// logger without transferring its lifetime. Restoration detects owner changes.
func BindDefault(logger *Logger) (func() error, error) {
	if logger == nil {
		return nil, errors.New("default logger binding requires a logger")
	}
	defaultState.mu.Lock()
	previous := defaultState.logger
	defaultState.logger = logger
	defaultState.mu.Unlock()
	var once sync.Once
	var restoreErr error
	return func() error {
		once.Do(func() {
			defaultState.mu.Lock()
			defer defaultState.mu.Unlock()
			if defaultState.logger != logger {
				restoreErr = errors.New("default logger changed while an explicit owner was active")
				return
			}
			defaultState.logger = previous
		})
		return restoreErr
	}, nil
}

// Default returns the global logger instance
func Default() *Logger {
	defaultState.mu.Lock()
	defer defaultState.mu.Unlock()
	if defaultState.logger != nil {
		return defaultState.logger
	}
	logger, err := NewLogger(false)
	if err != nil {
		// Do not route through an unvalidated sink or cache a failed initialization.
		log.Printf("Failed to initialize logger: %v", err)
		fallback := &Logger{}
		fallback.initLogWriters()
		return fallback
	}
	defaultState.logger = logger
	return logger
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
func (l *Logger) Health() LoggingHealth {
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
	if event.Severity == SevDebug && !l.debugEnabled {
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

// Emit routes an event through the default logger and its current output policy.
func Emit(event Event) error { return Default().Emit(event) }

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

// Convenience functions that operate on the default logger

// Info logs an info-level message using the default logger
func Info(msg string) {
	Default().Info(msg)
}

// Infof logs a formatted info-level message using the default logger
func Infof(format string, args ...interface{}) {
	Default().Infof(format, args...)
}

// Warn logs a warn-level message using the default logger
func Warn(msg string) {
	Default().Warn(msg)
}

// Warnf logs a formatted warn-level message using the default logger
func Warnf(format string, args ...interface{}) {
	Default().Warnf(format, args...)
}

// Error logs an error-level message using the default logger
func Error(msg string) {
	Default().Error(msg)
}

// Errorf logs a formatted error-level message using the default logger
func Errorf(format string, args ...interface{}) {
	Default().Errorf(format, args...)
}

// Debug logs a debug-level message using the default logger
func Debug(msg string) {
	Default().Debug(msg)
}

// Debugf logs a formatted debug-level message using the default logger
func Debugf(format string, args ...interface{}) {
	Default().Debugf(format, args...)
}
