package domain

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestPOSIXEnumerationCancellation(t *testing.T) {
	d := identityDomain(
		t,
		posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"),
		posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001"),
	)
	t.Run("user list", func(t *testing.T) {
		checkPOSIXEnumerationPhases(t, d, (*Domain).ListPOSIXUsers)
	})
	t.Run("group list", func(t *testing.T) {
		checkPOSIXEnumerationPhases(t, d, (*Domain).ListPOSIXGroups)
	})
}

func checkPOSIXEnumerationPhases[T any](t *testing.T, d *Domain, run func(*Domain) ([]T, error)) {
	t.Helper()
	t.Run("expired before warmup", func(t *testing.T) {
		cause := errors.New("caller stopped posix enumeration")
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
		defer cancel()
		got, err := run(d.WithContext(ctx))
		assertCanceledPOSIXEnumeration(t, got, err, context.DeadlineExceeded, cause)
	})
	for _, phase := range []struct {
		name        string
		checksEarly int64
	}{
		{name: "scan completion", checksEarly: 2},
		{name: "row conversion", checksEarly: 1},
		{name: "publication", checksEarly: 0},
	} {
		t.Run(phase.name, func(t *testing.T) {
			checkPOSIXEnumerationCancellation(t, d, run, phase.checksEarly)
		})
	}
}

func checkPOSIXEnumerationCancellation[T any](
	t *testing.T,
	d *Domain,
	run func(*Domain) ([]T, error),
	checksEarly int64,
) {
	t.Helper()
	cause := errors.New("caller canceled posix enumeration")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	got, err := run(view)
	if err != nil || len(got) != 1 {
		t.Fatalf("cached enumeration = %v, %v; want one row", got, err)
	}
	// With one eligible row, scan completion, conversion and publication
	// are the last three checks in order.
	ctx.checks.Store(initialChecks - ctx.checks.Load() - checksEarly)
	got, err = run(view)
	assertCanceledPOSIXEnumeration(t, got, err, context.Canceled, cause)
}

func TestPOSIXGroupEnumerationCancellationWhileWaitingForWarmup(t *testing.T) {
	d := identityDomain(t)
	gate := make(chan struct{}, 1)
	gate <- struct{}{}
	d.listGroupsWarmGate = gate
	cause := errors.New("caller stopped waiting for group warmup")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &waitingIdentityContext{Context: parent, entered: make(chan struct{}), once: sync.Once{}}
	type result struct {
		rows []*ldapattr.GroupInfo
		err  error
	}
	done := make(chan result, 1)
	go func() {
		rows, err := d.WithContext(ctx).ListPOSIXGroups()
		done <- result{rows: rows, err: err}
	}()
	select {
	case <-ctx.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("group enumeration did not reach the occupied gate")
	}
	cancel(cause)
	select {
	case got := <-done:
		assertCanceledPOSIXEnumeration(t, got.rows, got.err, context.Canceled, cause)
	case <-time.After(5 * time.Second):
		t.Fatal("canceled group enumeration blocked behind warmup")
	}
	if len(gate) != 1 {
		t.Fatal("canceled waiter released another request's gate")
	}
}

func TestPOSIXEnumerationCacheMissCancellation(t *testing.T) {
	d := identityDomain(t, posixEntry("nomapping", "user", "", "", "S-1-5-21-5-7-6-1002"))
	// A stopped domain marks fallback entry without attempting LDAP recovery.
	close(d.stopCh)
	if rows, err := d.ListPOSIXUsers(); err != nil || rows == nil || len(rows) != 0 {
		t.Fatalf("authoritative empty user list = %v, %v; want non-nil empty list", rows, err)
	}
	cause := errors.New("caller stopped during enumeration cache miss")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	if rows, err := view.ListPOSIXGroups(); rows != nil || !errors.Is(err, ErrStopped) {
		t.Fatalf("group cache miss = %v, %v; want fallback to observe stopped domain", rows, err)
	}
	// On the stopped path fallback returns before checking the request context,
	// so the last check belongs to the scan.
	ctx.checks.Store(initialChecks - ctx.checks.Load())
	rows, err := view.ListPOSIXGroups()
	assertCanceledPOSIXEnumeration(t, rows, err, context.Canceled, cause)
}

func assertCanceledPOSIXEnumeration[T any](t *testing.T, rows []T, err, status, cause error) {
	t.Helper()
	if rows != nil || !errors.Is(err, status) || !errors.Is(err, cause) {
		t.Fatalf("enumeration = %v, %v; want nil list and both %v and %v", rows, err, status, cause)
	}
}
