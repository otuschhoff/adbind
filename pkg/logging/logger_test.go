package logging

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestOwnedLoggersIsolateOutputDebugAndDrain(t *testing.T) {
	t.Parallel()

	first, firstSink := newOwnerTestLogger(t, true)
	second, secondSink := newOwnerTestLogger(t, false)
	var writes sync.WaitGroup
	writes.Go(func() {
		first.Debugf("first debug %d", 1)
		first.Warn("first warning")
	})
	writes.Go(func() {
		second.Debug("not enabled on second")
		second.Info("second info")
	})
	writes.Wait()
	closeLoggingFixture(t, first)

	if secondSink.closed.Load() {
		t.Fatal("closing first owner closed second sink")
	}
	second.Error("second error after first closed")
	closeLoggingFixture(t, second)

	for _, owner := range []struct {
		name string
		sink *fixtureSink
		want []Event
	}{
		{"first", firstSink, []Event{{Severity: SevDebug, Message: "first debug 1"}, {Severity: SevWarn, Message: "first warning"}}},
		{"second", secondSink, []Event{{Severity: SevInfo, Message: "second info"}, {Severity: SevError, Message: "second error after first closed"}}},
	} {
		t.Run(owner.name, func(t *testing.T) {
			got := owner.sink.records
			if len(got) != len(owner.want) {
				t.Fatalf("got %d records, want %d", len(got), len(owner.want))
			}
			for i, want := range owner.want {
				event := got[i].Event
				if event.ID != EventLegacy || event.Component != "legacy" || event.Severity != want.Severity || event.Message != want.Message {
					t.Errorf("record %d: got %+v, want legacy event with severity %v and message %q", i, event, want.Severity, want.Message)
				}
			}
		})
	}
}

func newOwnerTestLogger(t *testing.T, debug bool) (*Logger, *fixtureSink) {
	t.Helper()
	sink := new(fixtureSink)
	dispatcher, err := NewDispatcher(DispatcherOptions{}, SinkSpec{Name: "fixture", Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	logger := &Logger{dispatcher: dispatcher, debugEnabled: debug, shutdownTimeout: 2 * time.Second}
	logger.initLogWriters()
	t.Cleanup(func() { closeLoggingFixture(t, logger) })
	return logger, sink
}

func TestInitializationFailureCanRetryAndMirrorsAreBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	if _, err := NewLoggerWithOptions(Options{File: &FileOptions{Path: "relative.jsonl"}}); err == nil {
		t.Fatal("invalid file initialization accepted")
	}
	logger, err := NewLoggerWithOptions(Options{MirrorFilePath: path, AutoSuffixFile: true})
	if err != nil {
		t.Fatal("failed initialization poisoned retries", err)
	}
	defer closeLoggingFixture(t, logger)
	logger.Infof("bounded compatibility mirror")
	if logger.dispatcher == nil || logger.MirrorFilePath() == path {
		t.Fatal("mirror not structured/timestamped")
	}
	for _, worker := range logger.dispatcher.workers {
		if sink, ok := worker.spec.Sink.(*FileSink); ok && (sink.opts.MaxBytes != 10<<20 || sink.opts.MaxRetainedFiles != 7 || !sink.compressed || sink.opts.FamilyPath != path) {
			t.Fatal("mirror bypassed bounded defaults")
		}
	}
}
