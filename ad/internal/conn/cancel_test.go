package conn

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type closerFunc func() error

func (close closerFunc) Close() error { return close() }

func TestDetachedCancellationDoesNotCloseAndCleanupRepeats(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var closes atomic.Int32
	cleanup := CloseOnCancel(ctx, closerFunc(func() error { closes.Add(1); return nil }))
	cleanup()
	cleanup()
	cancel()
	if closes.Load() != 0 {
		t.Fatal("detached cancellation closed transport")
	}
}

func TestCleanupJoinsAlreadyStartedClose(t *testing.T) {
	for _, canceledFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "during-operation", true: "before-registration"}[canceledFirst], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			if canceledFirst {
				cancel()
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var released sync.Once
			releaseClose := func() { released.Do(func() { close(release) }) }
			t.Cleanup(releaseClose)
			cleanup := CloseOnCancel(ctx, closerFunc(func() error {
				close(entered)
				<-release
				return errors.New("best-effort transport close failure")
			}))
			cancel()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("cancellation did not close transport")
			}
			done := make(chan struct{})
			go func() { cleanup(); cleanup(); close(done) }()
			select {
			case <-done:
				t.Fatal("cleanup abandoned an active cancellation callback")
			case <-time.After(10 * time.Millisecond):
			}
			releaseClose()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("joined cancellation did not finish")
			}
		})
	}
}
