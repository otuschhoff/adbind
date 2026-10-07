package logging

import (
	"sync"
	"testing"
)

func TestDefaultConcurrentFirstUse(t *testing.T) {
	defaultMu.Lock()
	previous := defaultLogger
	defaultLogger = nil
	defaultMu.Unlock()
	t.Cleanup(func() {
		defaultMu.Lock()
		defaultLogger = previous
		defaultMu.Unlock()
	})
	const workers = 64
	start := make(chan struct{})
	results := make(chan *Logger, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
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
