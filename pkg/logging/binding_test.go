package logging

import (
	"testing"
	"time"
)

func TestConsoleDisabledDefaultLogger(t *testing.T) {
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

func TestDefaultBindingRestoresOwnersExactlyOnce(t *testing.T) {
	if _, err := BindDefault(nil); err == nil {
		t.Fatal("nil logger bound")
	}
	first, err := NewLoggerWithOptions(Options{DisableConsole: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, first)
	second, err := NewLoggerWithOptions(Options{DisableConsole: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, second)
	restoreFirst, err := BindDefault(first)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if restoreErr := restoreFirst(); restoreErr != nil {
			t.Error(restoreErr)
		}
	}()
	restoreSecond, err := BindDefault(second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if restoreErr := restoreSecond(); restoreErr != nil {
			t.Error(restoreErr)
		}
	}()
	if Default() != second {
		t.Fatal("legacy diagnostics did not reach the bound logger")
	}
	if err := restoreSecond(); err != nil || Default() != first {
		t.Fatal("previous logger not restored", err)
	}
	if err := restoreSecond(); err != nil || Default() != first {
		t.Fatal("duplicate restoration changed the logger", err)
	}
	if err := restoreFirst(); err != nil {
		t.Fatal(err)
	}
}
