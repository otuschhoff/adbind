package domain

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNameEnumerationCancellation(t *testing.T) {
	t.Run("user inventory", func(t *testing.T) {
		d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
		checkNameEnumerationCancellation(t, d, (*Domain).ListUsers, (*Domain).ListUsersTimed)
	})
	t.Run("group inventory", func(t *testing.T) {
		d := identityDomain(t, posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001"))
		checkNameEnumerationCancellation(t, d, (*Domain).ListGroups, (*Domain).ListGroupsTimed)
	})
}

func checkNameEnumerationCancellation[T any](
	t *testing.T,
	d *Domain,
	list func(*Domain) ([]T, error),
	listTimed func(*Domain) ([]T, CallDurations, error),
) {
	t.Helper()
	cause := errors.New("caller stopped name enumeration")
	t.Run("expired at admission", func(t *testing.T) {
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
		defer cancel()
		rows, err := list(d.WithContext(ctx))
		assertCanceledNameEnumeration(t, rows, err, context.DeadlineExceeded, cause)
	})
	for _, phase := range []struct {
		name        string
		checksEarly int64
	}{
		{name: "cache read", checksEarly: 2},
		{name: "before publication", checksEarly: 1},
		{name: "publication", checksEarly: 0},
	} {
		t.Run(phase.name, func(t *testing.T) {
			parent, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			ctx := &cancellingIdentityContext{
				Context: parent,
				checks:  atomic.Int64{},
				cancel:  func() { cancel(cause) },
			}
			const initialChecks = 1 << 30
			// Prime the index before measuring the stable cached path.
			if rows, err := list(d); err != nil || len(rows) != 1 {
				t.Fatalf("inventory = %v, %v; want one cached row", rows, err)
			}
			ctx.checks.Store(initialChecks)
			view := d.WithContext(ctx)
			if rows, _, err := listTimed(view); err != nil || len(rows) != 1 {
				t.Fatalf("timed inventory = %v, %v; want one cached row", rows, err)
			}
			ctx.checks.Store(initialChecks - ctx.checks.Load() - phase.checksEarly)
			rows, _, err := listTimed(view)
			assertCanceledNameEnumeration(t, rows, err, context.Canceled, cause)
		})
	}
}

func TestNameEnumerationCanceledCacheMiss(t *testing.T) {
	d := identityDomain(t)
	t.Run("user inventory", func(t *testing.T) {
		checkNameEnumerationMiss(t, d, (*Domain).ListUsers)
	})
	t.Run("group inventory", func(t *testing.T) {
		checkNameEnumerationMiss(t, d, (*Domain).ListGroups)
	})
}

func checkNameEnumerationMiss[T any](t *testing.T, d *Domain, list func(*Domain) ([]T, error)) {
	t.Helper()
	cause := errors.New("caller canceled empty name inventory")
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	ctx := &cancellingIdentityContext{Context: parent, checks: atomic.Int64{}, cancel: func() { cancel(cause) }}
	const initialChecks = 1 << 30
	ctx.checks.Store(initialChecks)
	view := d.WithContext(ctx)
	if rows, err := list(view); rows != nil || err == nil || !strings.Contains(err.Error(), "no LDAP DC connection") {
		t.Fatalf("inventory miss = %v, %v; want no-client error", rows, err)
	}
	// With no clients, the last two checks guard entry to and return from
	// client selection. Cancel at the first to exercise fallback admission.
	ctx.checks.Store(initialChecks - ctx.checks.Load() - 1)
	rows, err := list(view)
	assertCanceledNameEnumeration(t, rows, err, context.Canceled, cause)
}

func assertCanceledNameEnumeration[T any](t *testing.T, rows []T, err, status, cause error) {
	t.Helper()
	if rows != nil || !errors.Is(err, status) || !errors.Is(err, cause) {
		t.Fatalf("inventory = %v, %v; want nil list and both %v and %v", rows, err, status, cause)
	}
}
