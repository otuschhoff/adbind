package logging

import (
	"testing"
	"time"
)

func TestConsoleDisabledLogger(t *testing.T) {
	logger, err := NewLoggerWithOptions(Options{DisableConsole: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, logger)
	if logger.useStdout {
		t.Fatal("console-disabled logger retained stdout fallback")
	}
	if err := logger.Emit(Event{ID: EventLegacy, Severity: SevInfo, Message: "synthetic fixture"}); err != nil {
		t.Fatal(err)
	}
	for _, policy := range []DispatcherOptions{{RequireLocal: true}, {WriteTimeout: -time.Second}} {
		logger, err := NewLoggerWithOptions(Options{DisableConsole: true, Structured: &policy})
		if err == nil {
			closeLoggingFixture(t, logger)
			// An available journal satisfies RequireLocal on Linux.
			if !policy.RequireLocal || !isJournalAvailable() {
				t.Fatal("explicit dispatcher policy was bypassed")
			}
		}
	}
}
