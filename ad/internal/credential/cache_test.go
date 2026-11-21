package credential

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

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
		return client.NewWithKeytab("fixture", "EXAMPLE.TEST", keytab.New(), krbconfig.New()), nil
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
