package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func TestConfiguredBoundedLoggingOwnerAndSinkBounds(t *testing.T) {
	settings, err := effectiveLogging(&LoggingConfig{EventLog: EventLogConfig{Enabled: new(false)},
		File: FileLogConfig{Enabled: new(true), Path: filepath.Join(t.TempDir(), "private", "adbind.jsonl")}}, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	logger, err := settings.NewLogger(logging.Options{Debug: true, DisableConsole: true,
		Structured: &logging.DispatcherOptions{Generation: 11, Instance: "qualification"}})
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("compatible info")
	logger.Warnf("compatible %s", "warning")
	logger.Debugf("password=%s", "never-write-this")
	if err := logger.Emit(logging.Event{ID: logging.EventListener, Severity: logging.SevError, Component: "listener",
		CorrelationID: "request-1", Endpoint: "127.0.0.1:389", Outcome: "failed", ErrorCode: "bind_failed"}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(settings.FilePath)
	if err != nil || strings.Contains(string(data), "never-write-this") {
		t.Fatal("shared redaction/compatible methods failed", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 {
		t.Fatal("close did not flush bounded queue", len(lines))
	}
	var event logging.Event
	if err := json.Unmarshal([]byte(lines[3]), &event); err != nil || event.ID != logging.EventListener || event.CorrelationID != "request-1" ||
		event.Instance != "qualification" || event.Generation != 11 {
		t.Fatal("shared event identity lost", event, err)
	}
	health := logger.Health()
	found := false
	for _, sink := range health.Sinks {
		if sink.Name == "file" {
			found = sink.Written == 4 && sink.QueueBytes == 0
		}
	}
	if !found {
		t.Fatal("configured queue wiring/health failed", health)
	}
	for _, change := range []func(*EffectiveLogging){
		func(s *EffectiveLogging) { s.EventLogEnabled = true },
		func(s *EffectiveLogging) { s.SyslogEnabled = true; s.SyslogTransport = "udp" },
		func(s *EffectiveLogging) { s.FileEnabled = false },
		func(s *EffectiveLogging) { s.MaxQueueBytes = 1 },
	} {
		invalid := settings
		change(&invalid)
		if owner, err := invalid.NewLogger(logging.Options{DisableConsole: true}); err == nil {
			owner.Close()
			t.Fatal("unimplemented/misconfigured sink silently accepted", invalid)
		}
	}
}
