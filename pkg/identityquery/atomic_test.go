package identityquery

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestAtomicProjectionSharesFenceAndRetriesWholeRead(t *testing.T) {
	backend := fixtureBackend()
	service := serviceFor(t, backend)
	var changed atomic.Bool
	backend.onRead = func() {
		if changed.CompareAndSwap(false, true) {
			backend.revision.Add(1)
		}
	}
	opens, fences, attempts := 0, 0, 0
	open := service.scopes[0].Open
	service.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		opens++
		backend, fence := open(ctx)
		return backend, func() error {
			fences++
			return fence()
		}
	}
	var escaped context.Context
	err := service.Atomic(t.Context(), func(ctx context.Context) error {
		attempts++
		escaped = ctx
		if _, err := service.UserByName(ctx, "alice"); err != nil {
			return err
		}
		return service.Atomic(ctx, func(ctx context.Context) error {
			if _, err := service.GroupByGID(ctx, 2002); err != nil {
				return err
			}
			_, err := service.NetbiosName(ctx, "")
			return err
		})
	})
	if err != nil || attempts != 2 || opens != 2 || fences != 2 {
		t.Fatalf("atomic projection: attempts=%d opens=%d fences=%d err=%v; want two attempts and one fence per attempt",
			attempts, opens, fences, err)
	}
	if _, err := service.UserByName(escaped, "alice"); !errors.Is(err, context.Canceled) {
		t.Fatalf("escaped atomic context remained usable: %v", err)
	}
}

func TestAtomicProjectionRefusesPersistentChangeAndCancellation(t *testing.T) {
	backend := fixtureBackend()
	service := serviceFor(t, backend)
	backend.onRead = func() { backend.revision.Add(1) }
	err := service.Atomic(t.Context(), func(ctx context.Context) error {
		_, err := service.UserByName(ctx, "alice")
		return err
	})
	if CodeOf(err) != Busy || !errors.Is(err, ldapattr.ErrIdentityChanged) {
		t.Fatalf("unstable atomic projection succeeded: %v", err)
	}
	backend.onRead = nil
	ctx, cancel := context.WithCancel(t.Context())
	err = service.Atomic(ctx, func(ctx context.Context) error {
		cancel()
		_, readErr := service.UserByName(ctx, "alice")
		return readErr
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled nested read succeeded: %v", err)
	}
	if err := service.Atomic(t.Context(), nil); CodeOf(err) != InvalidRequest {
		t.Fatalf("nil callback accepted: %v", err)
	}
}

func TestAtomicProjectionDoesNotBorrowAnotherServiceView(t *testing.T) {
	left, right := serviceFor(t, fixtureBackend()), serviceFor(t, fixtureBackend())
	var rightOpens atomic.Int32
	open := right.scopes[0].Open
	right.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		rightOpens.Add(1)
		return open(ctx)
	}
	if err := left.Atomic(t.Context(), func(ctx context.Context) error {
		_, err := right.UserByName(ctx, "alice")
		return err
	}); err != nil || rightOpens.Load() != 1 {
		t.Fatalf("unrelated service inherited another query view: %v", err)
	}
}
