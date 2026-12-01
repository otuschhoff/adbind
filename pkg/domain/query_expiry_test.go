package domain

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestQueryCheckpointValidationPreservesCancellationCause(t *testing.T) {
	d := identityDomain(t)
	setup, stopSetup := context.WithCancel(t.Context())
	defer stopSetup()
	check, err := d.QueryCheckpoint(setup)
	if err != nil {
		t.Fatal(err)
	}
	stopSetup()
	if err := check(t.Context()); err != nil {
		t.Fatalf("checkpoint retained the setup context: %v", err)
	}

	cause := errors.New("caller stopped checkpoint validation")
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(cause)
		if err := check(ctx); !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
			t.Fatalf("validate = %v; want cancellation status and cause", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
		defer cancel()
		if err := check(ctx); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, cause) {
			t.Fatalf("validate = %v; want deadline status and cause", err)
		}
	})
	if err := check(t.Context()); err != nil {
		t.Fatalf("canceled validation poisoned a subsequent check: %v", err)
	}
}

func TestQueryFencePreservesCancellationAfterCapture(t *testing.T) {
	d := identityDomain(t)
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	fence := d.WithContext(ctx).QueryFence()
	if err := fence(); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("caller stopped composed query")
	cancel(cause)
	if err := fence(); !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
		t.Fatalf("fence = %v; want cancellation status and cause", err)
	}
}

func TestComposedQueryFenceRejectsElapsedAttributeExpiryWithoutAWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
		d := identityDomain(t, user)
		record, found, err := d.LDAPCacheState().LoadObjectRecordByDN(user.DN)
		if err != nil || !found {
			t.Fatalf("missing expiry fixture: %v", err)
		}
		expiry := time.Now().Add(300 * time.Millisecond)
		record.AttributeExpiry["uidnumber"] = expiry
		if err := d.identityStore().SetCBORWithExpiry("ldap:obj:v2:example.test:cn=alice,dc=example,dc=test", &record, record.ExpiresAt); err != nil {
			t.Fatal(err)
		}
		fence := d.QueryFence()
		if err := fence(); err != nil {
			t.Fatalf("fresh fence failed: %v", err)
		}
		revision := d.identityStore().Revision()
		// Persisted expiry is wall time; synthetic time makes the exact boundary portable.
		time.Sleep(time.Until(expiry) - time.Nanosecond)
		if err := fence(); err != nil {
			t.Fatalf("fence rejected a result one nanosecond before expiry: %v", err)
		}
		time.Sleep(time.Nanosecond)
		if d.identityStore().Revision() != revision {
			t.Fatal("expiry test unexpectedly used a write")
		}
		if err := fence(); !errors.Is(err, ldapattr.ErrIdentityChanged) || !errors.Is(err, ldapattr.ErrInvalidMapping) {
			t.Fatalf("composed result survived attribute expiry without a store revision: %v", err)
		}
	})
}
