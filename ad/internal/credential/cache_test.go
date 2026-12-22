package credential

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestCacheClockPanicDoesNotDeadlockWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fail atomic.Bool
		api, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{Now: func() time.Time {
			if fail.Load() {
				panic("synthetic clock failure")
			}
			return time.Now()
		}})
		if err != nil {
			t.Fatal(err)
		}
		cache, ok := api.(*Cache)
		if !ok {
			t.Fatalf("cache constructor returned %T, want *Cache", api)
		}
		creator := func(context.Context) (*client.Client, error) {
			return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
		}
		lease, _, err := cache.Acquire(t.Context(), "key", creator)
		if err != nil {
			t.Fatal(err)
		}
		entered, finish := make(chan struct{}), make(chan struct{})
		pending := make(chan error, 1)
		go func() {
			_, _, acquireErr := cache.Acquire(t.Context(), "pending", func(ctx context.Context) (*client.Client, error) {
				close(entered)
				<-finish
				return creator(ctx)
			})
			pending <- acquireErr
		}()
		<-entered
		fail.Store(true)
		time.Sleep(time.Second)
		synctest.Wait()
		select {
		case <-cache.WorkerDone():
		default:
			t.Fatal("worker did not stop after clock failure")
		}
		fail.Store(false)
		close(finish)
		if err := <-pending; err == nil || !strings.Contains(err.Error(), "clock panicked") {
			t.Fatalf("pending creation did not surface worker failure: %v", err)
		}
		if _, _, err := cache.Acquire(t.Context(), "other", creator); err == nil || !strings.Contains(err.Error(), "clock panicked") {
			t.Fatalf("worker failure not surfaced: %v", err)
		}
		lease.Release()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := cache.Close(ctx); err == nil || !strings.Contains(err.Error(), "clock panicked") {
			t.Fatalf("close did not surface worker failure: %v", err)
		}
	})
}

func TestCacheClockPanicDuringCreationAndUse(t *testing.T) {
	var fail atomic.Bool
	api, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{Now: func() time.Time {
		if fail.Load() {
			panic("synthetic clock failure")
		}
		return time.Now()
	}})
	if err != nil {
		t.Fatal(err)
	}
	cache, ok := api.(*Cache)
	if !ok {
		t.Fatalf("cache constructor returned %T, want *Cache", api)
	}
	creator := func(context.Context) (*client.Client, error) {
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	}
	if _, _, acquireErr := cache.Acquire(t.Context(), "bad", func(ctx context.Context) (*client.Client, error) {
		value, createErr := creator(ctx)
		fail.Store(true)
		return value, createErr
	}); acquireErr == nil || !strings.Contains(acquireErr.Error(), "clock panicked") {
		t.Fatalf("creation clock failure: %v", acquireErr)
	}
	fail.Store(false)
	lease, _, err := cache.Acquire(t.Context(), "good", creator)
	if err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if err := lease.Use(t.Context(), func(*client.Client) error { t.Error("operation executed"); return nil }); err == nil || !strings.Contains(err.Error(), "clock panicked") {
		t.Fatalf("lease clock failure: %v", err)
	}
	fail.Store(false)
	lease.Release()
	if err := cache.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestQueuedUseRechecksExpiryAfterSerialization(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	api, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{TTL: time.Second, Now: func() time.Time { return time.Unix(0, clock.Load()) }})
	if err != nil {
		t.Fatal(err)
	}
	cache, ok := api.(*Cache)
	if !ok {
		t.Fatalf("cache constructor returned %T, want *Cache", api)
	}
	defer func() {
		if closeErr := cache.Close(t.Context()); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	lease, _, err := cache.Acquire(t.Context(), "fixture", func(context.Context) (*client.Client, error) {
		return client.NewWithKeytab("fixture", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	entered, finish := make(chan struct{}), make(chan struct{})
	first, second := make(chan error, 1), make(chan error, 1)
	go func() {
		first <- lease.Use(t.Context(), func(*client.Client) error { close(entered); <-finish; return nil })
	}()
	<-entered
	go func() {
		second <- lease.Use(t.Context(), func(*client.Client) error { t.Error("expired queued operation executed"); return nil })
	}()
	deadline := time.Now().Add(time.Second)
	for {
		cache.mu.Lock()
		joined := lease.entry.refs == 3
		cache.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			close(finish)
			if err := <-first; err != nil {
				t.Error(err)
			}
			if err := <-second; err != nil {
				t.Error(err)
			}
			t.Fatal("queued operation did not retain reference")
		}
		runtime.Gosched()
	}
	clock.Add(int64(2 * time.Second))
	close(finish)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, ErrClientExpired) {
		t.Fatal("expiry ignored after queue", err)
	}
	lease.Release()
	if _, err := lease.Retain(); !errors.Is(err, context.Canceled) {
		t.Fatal("released reference retained", err)
	}
}
