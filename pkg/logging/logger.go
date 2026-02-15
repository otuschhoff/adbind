package logging

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"

	"github.com/coreos/go-systemd/v22/journal"
)

// Logger wraps logging to both stdout and systemd journal
type Logger struct {
	mu               sync.Mutex
	infoLog          *log.Logger
	warnLog          *log.Logger
	errorLog         *log.Logger
	debugLog         *log.Logger
	useJournal       bool
	useStdout        bool
	journalEnabled   bool
	journalConnected bool
	debugEnabled     bool
}

var (
	defaultLogger *Logger
	loggerOnce    sync.Once
)

// Severity levels understood by systemd journal
type Severity int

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
	var err error
	loggerOnce.Do(func() {
		defaultLogger, err = NewLogger(debugFlag)
	})
	return err
}

// NewLogger creates a new logger instance.
// It detects whether running under systemd and configures output accordingly.
// debugFlag enables debug-level logging.
func NewLogger(debugFlag bool) (*Logger, error) {
	l := &Logger{
		debugEnabled: debugFlag,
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
	l.infoLog = log.New(l.newWriter(SevInfo), "[INFO] ", log.LstdFlags|log.Lshortfile)
	l.warnLog = log.New(l.newWriter(SevWarn), "[WARN] ", log.LstdFlags|log.Lshortfile)
	l.errorLog = log.New(l.newWriter(SevError), "[ERROR] ", log.LstdFlags|log.Lshortfile)
	l.debugLog = log.New(l.newWriter(SevDebug), "[DEBUG] ", log.LstdFlags|log.Lshortfile)

	return l, nil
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
	msg := strings.TrimSuffix(string(p), "\n")

	// Write to stdout if configured
	if mw.logger.useStdout {
		// Remove double prefix if present (log.Logger adds it)
		outputMsg := msg
		if strings.HasPrefix(msg, "[INFO] ") || strings.HasPrefix(msg, "[WARN] ") ||
			strings.HasPrefix(msg, "[ERROR] ") || strings.HasPrefix(msg, "[DEBUG] ") {
			// Already has prefix from log.Logger
			outputMsg = msg
		}
		fmt.Fprintln(os.Stdout, outputMsg)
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

	return len(p), nil
}

// Close closes the logger and releases resources
func (l *Logger) Close() error {
	// Currently nothing to close, but keep for future extensibility
	return nil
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
