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

func TestLeaseZeroValueAndInvalidArgumentsDoNotPanic(t *testing.T) {
	var nilLease *Lease
	nilLease.Release()
	if nilLease.Identity() != "" || !nilLease.Released() {
		t.Fatalf("unexpected nil lease state: identity=%q released=%t", nilLease.Identity(), nilLease.Released())
	}
	if err := nilLease.Use(t.Context(), func(*client.Client) error { return nil }); err == nil {
		t.Fatal("expected error for nil lease Use")
	}
	if _, _, err := nilLease.MarshalInitialTGT(); err == nil {
		t.Fatal("expected error for nil lease MarshalInitialTGT")
	}
	if _, err := nilLease.Retain(); err == nil {
		t.Fatal("expected error for nil lease Retain")
	}
	if err := nilLease.ReserveSPN("ldap/dc.example.test", 1); err == nil {
		t.Fatal("expected error for nil lease ReserveSPN")
	}

	zero := &Lease{}
	zero.Release()
	if zero.Identity() != "" {
		t.Fatalf("unexpected zero lease identity: %q", zero.Identity())
	}
	if err := zero.Use(t.Context(), func(*client.Client) error { return nil }); err == nil {
		t.Fatal("expected error for zero lease Use")
	}
	if _, _, err := zero.MarshalInitialTGT(); err == nil {
		t.Fatal("expected error for zero lease MarshalInitialTGT")
	}
	if _, err := zero.Retain(); err == nil {
		t.Fatal("expected error for zero lease Retain")
	}
	if err := zero.ReserveSPN("", 1); err == nil {
		t.Fatal("expected error for empty SPN")
	}
}

func TestGetOrCreateNilCreatorAndCapacityReclaim(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	api, err := NewMemoryClientCacheWithOptions(ClientCacheOptions{
		MaxClients: 1,
		TTL:        time.Second,
		Now:        func() time.Time { return time.Unix(0, clock.Load()) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := api.Close(t.Context()); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if _, _, nilErr := api.GetOrCreate("k", nil); nilErr == nil || !strings.Contains(nilErr.Error(), "missing Kerberos client factory") {
		t.Fatalf("nil creator error = %v, want missing factory error", nilErr)
	}
	factory := func() (*client.Client, error) {
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	}
	if _, _, err := api.GetOrCreate("k1", factory); err != nil {
		t.Fatalf("first GetOrCreate failed: %v", err)
	}
	api.Clear()
	if _, _, err := api.GetOrCreate("k2", factory); err != nil {
		t.Fatalf("GetOrCreate after Clear failed (legacy leak): %v", err)
	}
	clock.Add(int64(2 * time.Second))
	if _, _, err := api.GetOrCreate("k3", factory); err != nil {
		t.Fatalf("GetOrCreate after expiry failed (legacy leak): %v", err)
	}
}

func TestCanceledNonLastWaiterDoesNotBlockOnSharedCreator(t *testing.T) {
	cache, ok := NewMemoryClientCache().(*Cache)
	if !ok {
		t.Fatal("expected concrete *Cache")
	}
	entered := make(chan struct{})
	unblock := make(chan struct{})
	factory := func(context.Context) (*client.Client, error) {
		close(entered)
		<-unblock
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	}
	firstDone := make(chan error, 1)
	go func() {
		lease, _, err := cache.Acquire(t.Context(), "shared", factory)
		lease.Release()
		firstDone <- err
	}()
	<-entered
	ctx, cancel := context.WithCancel(t.Context())
	secondDone := make(chan error, 1)
	go func() {
		_, _, err := cache.Acquire(ctx, "shared", factory)
		secondDone <- err
	}()
	deadline := time.Now().Add(time.Second)
	for cache.PendingWaiters() < 2 {
		if time.Now().After(deadline) {
			close(unblock)
			t.Fatal("second waiter did not coalesce")
		}
		runtime.Gosched()
	}
	cancel()
	select {
	case err := <-secondDone:
		if !errors.Is(err, context.Canceled) {
			close(unblock)
			t.Fatalf("second Acquire error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		close(unblock)
		t.Fatal("canceled non-last waiter blocked on shared creator")
	}
	close(unblock)
	if err := <-firstDone; err != nil {
		t.Fatalf("first Acquire error = %v", err)
	}
	if err := cache.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestMarshalInitialTGTChecksReleasedLease(t *testing.T) {
	cache, ok := NewMemoryClientCache().(*Cache)
	if !ok {
		t.Fatal("expected concrete *Cache")
	}
	defer func() {
		if err := cache.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	lease, _, err := cache.Acquire(t.Context(), "tgt", func(context.Context) (*client.Client, error) {
		return client.NewWithKeytab("user", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
	})
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	if _, _, err := lease.MarshalInitialTGT(); !errors.Is(err, context.Canceled) {
		t.Fatalf("MarshalInitialTGT after Release = %v, want context.Canceled", err)
	}
}
