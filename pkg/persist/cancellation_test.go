package persist

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestContextIterationStopsAtRecordAndPageBoundaries(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	for index := range 257 {
		if err := store.SetCBOR(fmt.Sprintf("scan:%03d", index), index); err != nil {
			t.Fatal(err)
		}
	}
	for _, count := range []int{0, 1, 128, 129, 257} {
		ctx, cancel := context.WithCancel(t.Context())
		if count == 0 {
			cancel()
		}
		calls := 0
		err := store.IterateCBORPrefixContext(ctx, "scan:", func() any { return new(int) }, func(string, any) error {
			calls++
			if calls == count {
				cancel()
			}
			return store.SetCBOR("outside-scan", calls)
		})
		cancel()
		if !errors.Is(err, context.Canceled) || calls != count {
			t.Fatalf("cancel at %d: callbacks=%d error=%v", count, calls, err)
		}
	}
	var nilStore *Store
	ctx, cancel := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer cancel()
	if err := nilStore.IterateCBORPrefixContext(ctx, "", func() any { return new(int) }, func(string, any) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("nil-store path hid deadline: %v", err)
	}
}

type cancellingStoreContext struct {
	context.Context
	checks atomic.Int64
	cancel context.CancelFunc
}

func (ctx *cancellingStoreContext) Err() error {
	if ctx.checks.Add(-1) == 0 {
		ctx.cancel()
	}
	return ctx.Context.Err()
}

func TestContextIterationStopsWithinExpiredPage(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if updateErr := store.Update(func(tx *Transaction) error {
		for index := range 257 {
			key := []byte(fmt.Sprintf("expired:%03d", index))
			value := encodeValue(time.Unix(1, 0), []byte{0x01})
			if putErr := tx.tx.Bucket([]byte(bucketKV)).Put(key, value); putErr != nil {
				return putErr
			}
		}
		return nil
	}); updateErr != nil {
		t.Fatal(updateErr)
	}
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := &cancellingStoreContext{Context: parent, cancel: cancel}
	ctx.checks.Store(4)
	err = store.IterateCBORPrefixContext(ctx, "expired:", func() any { return new(int) }, func(string, any) error { t.Fatal("expired record reached callback"); return nil })
	if !errors.Is(err, context.Canceled) || ctx.checks.Load() != 0 {
		t.Fatalf("expired cursor scan ignored cancellation: %v checks=%d", err, ctx.checks.Load())
	}
}

func TestContextIterationPreservesCallbackDeadline(t *testing.T) {
	store, err := Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if setErr := store.SetCBOR("deadline:1", 1); setErr != nil {
		t.Fatal(setErr)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = store.IterateCBORPrefixContext(ctx, "deadline:", func() any { return new(int) }, func(string, any) error {
		deadline, stop := context.WithTimeout(ctx, time.Millisecond)
		defer stop()
		<-deadline.Done()
		return deadline.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("callback deadline lost: %v", err)
	}
}

func TestCancellationDoesNotConcealPersistenceFailures(t *testing.T) {
	var tracker HealthTracker
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, fmt.Errorf("read page: %w", context.Canceled), fmt.Errorf("read object: %w", context.DeadlineExceeded)} {
		if _, emit := tracker.record(LDAPObject, Iterate, cause, time.Now()); emit || len(tracker.snapshot()) != 0 {
			t.Fatal("request cancellation reported as durability failure")
		}
	}
	if _, emit := tracker.record(LDAPObject, Iterate, fmt.Errorf("scan: %w", errors.Join(context.Canceled, ErrCorrupt)), time.Now()); !emit {
		t.Fatal("a real corruption joined with cancellation was hidden")
	}
}

type cancellationMatchingFailure struct{}

func (cancellationMatchingFailure) Error() string { return "persistence failure" }
func (cancellationMatchingFailure) Is(target error) bool {
	return errors.Is(target, context.Canceled)
}

func TestCancellationMatchAloneDoesNotConcealPersistenceFailure(t *testing.T) {
	var tracker HealthTracker
	if _, emit := tracker.record(LDAPObject, Iterate, cancellationMatchingFailure{}, time.Now()); !emit {
		t.Fatal("a storage failure with a custom cancellation match was hidden")
	}
}
