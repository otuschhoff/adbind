package logging

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type captureSink struct {
	mu      sync.Mutex
	records []Record
}

func (s *captureSink) Write(_ context.Context, record Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, record)
	return nil
}

func (s *captureSink) Close() error { return nil }

func (s *captureSink) snapshot() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, len(s.records))
	copy(out, s.records)
	return out
}

func TestLoggerSlogNil(t *testing.T) {
	var logger *Logger
	if logger.Slog() != nil {
		t.Fatal("nil Logger.Slog() returned non-nil *slog.Logger")
	}
}

func TestLoggerSlogRoutesComponentAndFields(t *testing.T) {
	sink := &captureSink{}
	dispatcher, err := NewDispatcher(DispatcherOptions{
		Instance:       "test-instance",
		MaxQueueEvents: 16,
	}, SinkSpec{Name: "capture", Local: true, Sink: sink})
	if err != nil {
		t.Fatalf("NewDispatcher failed: %v", err)
	}
	logger := &Logger{
		dispatcher:      dispatcher,
		debugEnabled:    false,
		shutdownTimeout: time.Second,
	}
	t.Cleanup(func() {
		if closeErr := logger.Close(); closeErr != nil {
			t.Errorf("close logger: %v", closeErr)
		}
	})

	slogger := logger.Slog()
	slogger.With("component", "kerberos").Debug("suppressed debug")
	slogger.With("component", "kerberos").Warn("ad exchange",
		"protocol", "krb5",
		"request", "as",
		"server", "dc1.example.test",
		"outcome", "failed",
		"reason", "kdc_timeout",
		"duration_ms", int64(42),
	)
	if err := logger.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	records := sink.snapshot()
	if len(records) != 1 {
		t.Fatalf("recorded %d events, want 1", len(records))
	}
	got := records[0].Event
	if got.Severity != SevWarn || got.Component != "kerberos" || got.Endpoint != "dc1.example.test" ||
		got.Outcome != "failed" || got.ErrorCode != "kdc_timeout" || got.Duration != int64(42*time.Millisecond) {
		t.Fatalf("unexpected structured event: %+v", got)
	}
	if !strings.Contains(got.Message, "ad exchange") || !strings.Contains(got.Message, "protocol=krb5") || !strings.Contains(got.Message, "request=as") {
		t.Fatalf("unexpected message: %q", got.Message)
	}
}
