package kerberos

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestConcurrentAcquireRetainsSharedKeysAfterCallerCancellation(t *testing.T) {
	entered, finish := make(chan struct{}), make(chan struct{})
	var enteredOnce sync.Once
	peer := &fixture{}
	owner, _ := fixtureOwner(t, func(options *Options) {
		options.KDCProvider = KDCProviderFunc(func(ctx context.Context, _ string) ([]string, error) {
			enteredOnce.Do(func() { close(entered) })
			select {
			case <-finish:
				return []string{"dc.example.test:88"}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	}, peer)
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { _, err := owner.Acquire(ctx); first <- err }()
	<-entered
	second := make(chan *Lease, 1)
	failures := make(chan error, 1)
	go func() {
		lease, err := owner.Acquire(t.Context())
		second <- lease
		failures <- err
	}()
	deadline := time.Now().Add(time.Second)
	for {
		_, waiters := owner.selection.Snapshot()
		if waiters == 2 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			close(finish)
			if lease := <-second; lease != nil {
				lease.Release()
			}
			t.Fatal("second caller did not join shared authentication")
		}
		runtime.Gosched()
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(finish)
	lease := <-second
	if err := <-failures; err != nil {
		t.Fatal("canceled caller erased shared credentials", err)
	}
	defer lease.Release()
	if _, err := lease.ServiceTicket(t.Context(), "host/dc.example.test"); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedRepeatedCloseReportsBorrowedWorkAndLeases(t *testing.T) {
	entered, finish := make(chan struct{}), make(chan struct{})
	owner, _ := fixtureOwner(t, func(options *Options) {
		options.KDCProvider = KDCProviderFunc(func(context.Context, string) ([]string, error) {
			close(entered)
			<-finish
			return []string{"dc.example.test:88"}, nil
		})
	}, &fixture{})
	done := make(chan error, 1)
	go func() { _, err := owner.Acquire(t.Context()); done <- err }()
	<-entered
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := owner.Close(ctx); !errors.Is(err, context.Canceled) {
		close(finish)
		t.Fatal("uncooperative provider disappeared", err)
	}
	select {
	case err := <-done:
		close(finish)
		t.Fatal("shared authentication returned before its worker joined", err)
	default:
	}
	close(finish)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(ctx); err != nil {
		t.Fatal("fully drained repeated close lost", err)
	}
	other, _ := fixtureOwner(t, nil, &fixture{})
	lease, err := other.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if err := other.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("outstanding lease disappeared", err)
	}
	lease.Release()
	if err := other.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}
