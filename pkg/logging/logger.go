package logging

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-systemd/v22/journal"
)

// Logger wraps logging to both stdout and systemd journal
type Logger struct {
	mu               sync.Mutex
	infoLog          *log.Logger
	warnLog          *log.Logger
	errorLog         *log.Logger
	debugLog         *log.Logger
	fileLog          *os.File
	mirrorFilePath   string
	useJournal       bool
	useStdout        bool
	useFile          bool
	journalEnabled   bool
	journalConnected bool
	debugEnabled     bool
}

var (
	defaultLogger *Logger
	loggerOnce    sync.Once
	defaultMu     sync.Mutex
)

// Severity levels understood by systemd journal
type Severity int

// Options configures logger initialization behavior.
type Options struct {
	Debug          bool
	MirrorFilePath string
	AutoSuffixFile bool
}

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
	defaultMu.Lock()
	defer defaultMu.Unlock()
	var err error
	loggerOnce.Do(func() {
		defaultLogger, err = NewLoggerWithOptions(opts)
	})
	return err
}

// NewLogger creates a new logger instance.
// It detects whether running under systemd and configures output accordingly.
// debugFlag enables debug-level logging.
func NewLogger(debugFlag bool) (*Logger, error) {
	return NewLoggerWithOptions(Options{Debug: debugFlag})
}

// NewLoggerWithOptions creates a new logger instance with advanced options.
func NewLoggerWithOptions(opts Options) (*Logger, error) {
	l := &Logger{
		debugEnabled: opts.Debug,
	}

	// Detect if running under systemd
	underSystemd := isRunningUnderSystemd()
	journalAvailable := isJournalAvailable()

	// Configuration logic:
	// - If under systemd: journal-only (no stdout)
	// - If journal available: dual output (stdout + journal)
	// - Otherwise: stdout only
	if underSystemd {
		l.useStdout = false
		l.useJournal = true
		l.journalEnabled = true
		l.journalConnected = true
	} else if journalAvailable {
		l.useStdout = true
		l.useJournal = true
		l.journalEnabled = true
		l.journalConnected = true
	} else {
		l.useStdout = true
		l.useJournal = false
		l.journalEnabled = false
		l.journalConnected = false
	}

	// Create loggers
	l.infoLog = log.New(l.newWriter(SevInfo), "", log.LstdFlags)
	l.warnLog = log.New(l.newWriter(SevWarn), "", log.LstdFlags)
	l.errorLog = log.New(l.newWriter(SevError), "", log.LstdFlags)
	l.debugLog = log.New(l.newWriter(SevDebug), "", log.LstdFlags)

	if strings.TrimSpace(opts.MirrorFilePath) != "" {
		resolvedPath := strings.TrimSpace(opts.MirrorFilePath)
		if opts.AutoSuffixFile {
			resolvedPath = withTimestampSuffix(resolvedPath, time.Now().UTC())
		}
		if dir := filepath.Dir(resolvedPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return nil, fmt.Errorf("failed to create log directory %q: %w", dir, err)
			}
		}
		fh, err := os.OpenFile(resolvedPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			return nil, fmt.Errorf("failed to open log file %q: %w", resolvedPath, err)
		}
		l.fileLog = fh
		l.mirrorFilePath = resolvedPath
		l.useFile = true
	}

	return l, nil
}

func withTimestampSuffix(path string, ts time.Time) string {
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

// isRunningUnderSystemd detects if the process is running under systemd
func isRunningUnderSystemd() bool {
	// Check 1: Standard method - if systemd is managing this process
	if os.Getenv("INVOCATION_ID") != "" {
		return true
	}

	// Check 2: Check if running in a systemd service context
	if os.Getenv("JOURNAL_STREAM") != "" {
		return true
	}

	return false
}

// isJournalAvailable checks if the systemd journal socket is accessible
func isJournalAvailable() bool {
	_, err := os.Stat("/run/systemd/journal/socket")
	return err == nil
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

// Default returns the global logger instance
func Default() *Logger {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	if defaultLogger == nil {
		// Fallback if Init was not called
		var err error
		defaultLogger, err = NewLogger(false)
		if err != nil {
			// This shouldn't happen, but handle it gracefully
			log.Printf("Failed to initialize logger: %v", err)
		}
	}
	return defaultLogger
}

// multiWriter implements io.Writer and writes to both stdout and journal as needed
type multiWriter struct {
	logger   *Logger
	severity Severity
}

func (mw *multiWriter) Write(p []byte) (int, error) {
	mw.logger.mu.Lock()
	defer mw.logger.mu.Unlock()

	msg := strings.TrimSuffix(string(p), "\n")

	// Write to stdout if configured
	if mw.logger.useStdout {
		fmt.Fprintln(os.Stdout, msg)
	}

	// Write to journal if configured and connected
	if mw.logger.journalEnabled && mw.logger.journalConnected {
		err := journal.Send(msg, journal.Priority(mw.severity), map[string]string{
			"PRIORITY": fmt.Sprintf("%d", mw.severity),
		})
		if err != nil {
			// If journal write fails, fall back to stderr
			fmt.Fprintf(os.Stderr, "journal.Send failed: %v\n", err)
		}
	}

	if mw.logger.useFile && mw.logger.fileLog != nil {
		if _, err := fmt.Fprintln(mw.logger.fileLog, msg); err != nil {
			fmt.Fprintf(os.Stderr, "file log write failed: %v\n", err)
		}
	}

	return len(p), nil
}

// Close closes the logger and releases resources
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fileLog != nil {
		err := l.fileLog.Close()
		l.fileLog = nil
		l.useFile = false
		return err
	}
	return nil
}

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
