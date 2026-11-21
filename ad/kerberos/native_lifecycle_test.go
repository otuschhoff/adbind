package kerberos

import (
	"context"
	"errors"
	"testing"
)

func TestNativeReferenceCapacityCloseAndCleanupRetry(t *testing.T) {
	owner := sourceOwner(t, Options{Source: SourceSSPI, MaxClients: 1})
	lease, err := owner.reserveNative(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, reserveErr := owner.reserveNative(false); !errors.Is(reserveErr, ErrCapacity) {
		t.Fatal("native credential bound was not enforced", reserveErr)
	}
	contextRef, err := owner.reserveNative(true)
	if err != nil {
		t.Fatal("one-credential capacity prevented a security context", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := owner.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("outstanding native references were not retained on timed-out Close", err)
	}
	cause := errors.New("synthetic native cleanup failure")
	fail := true
	lease.cleanup = func() error {
		if fail {
			return cause
		}
		return nil
	}
	lease.release(cause)
	contextRef.release(nil)
	if err := owner.Close(t.Context()); !errors.Is(err, cause) {
		t.Fatal("native release failure was not reported by Close", err)
	}
	fail = false
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal("later Close could not retry failed native cleanup", err)
	}
	lease.release(nil)
	contextRef.release(nil)
	if owner.nativeActive != 0 || owner.nativeCredentials != 0 || owner.nativeContexts != 0 {
		t.Fatal("idempotent release did not drain native resource accounting")
	}
}
