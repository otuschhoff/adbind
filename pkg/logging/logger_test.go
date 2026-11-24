package logging

import (
	"path/filepath"
	"sync"
	"testing"
)

func TestDefaultConcurrentFirstUse(t *testing.T) {
	defaultState.mu.Lock()
	previous := defaultState.logger
	defaultState.logger = nil
	defaultState.mu.Unlock()
	t.Cleanup(func() {
		defaultState.mu.Lock()
		created := defaultState.logger
		defaultState.logger = previous
		defaultState.mu.Unlock()
		if created != nil && created != previous {
			if err := created.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	const workers = 64
	start := make(chan struct{})
	results := make(chan *Logger, workers)
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			results <- Default()
		}()
	}
	close(start)
	group.Wait()
	close(results)
	expected := Default()
	for logger := range results {
		if logger != expected || logger == nil || logger.infoLog == nil || logger.warnLog == nil || logger.debugLog == nil || logger.errorLog == nil {
			t.Fatal("concurrent callers must share one fully initialized logger")
		}
	}
}

func TestInitializationFailureCanRetryAndMirrorsAreBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "adbind.jsonl")
	defaultState.mu.Lock()
	previous := defaultState.logger
	defaultState.logger = nil
	defaultState.mu.Unlock()
	t.Cleanup(func() {
		defaultState.mu.Lock()
		created := defaultState.logger
		defaultState.logger = previous
		defaultState.mu.Unlock()
		if created != nil {
			if err := created.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	if err := InitWithOptions(Options{File: &FileOptions{Path: "relative.jsonl"}}); err == nil {
		t.Fatal("invalid file initialization accepted")
	}
	if err := InitWithOptions(Options{MirrorFilePath: path, AutoSuffixFile: true}); err != nil {
		t.Fatal("failed initialization poisoned retries", err)
	}
	logger := Default()
	if logger == nil {
		t.Fatal("default logger is nil")
	}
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
