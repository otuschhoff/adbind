package adclient_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
)

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "i/o timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

func TestAdclientControlDNAndResultExports(t *testing.T) {
	t.Parallel()

	// Compile-time checks: Client, RaceClient, and SearchView all implement directory.Querier.
	var (
		_ directory.Querier = (*adclient.Client)(nil)
		_ directory.Querier = (*adclient.RaceClient)(nil)
		_ directory.Querier = (*adclient.SearchView)(nil)
	)

	show := adclient.ShowDeletedControl()
	if show.OID != adclient.ControlOIDShowDeleted || !show.Criticality {
		t.Fatalf("unexpected ShowDeletedControl: %+v", show)
	}
	sd := adclient.SDFlagsControl(7)
	if flags, ok := adclient.DecodeSDFlagsControl(sd); !ok || flags != 7 {
		t.Fatalf("DecodeSDFlagsControl = (%d, %v), want (7, true)", flags, ok)
	}
	guid := make([]byte, 16)
	guid[0], guid[15] = 0xAA, 0xBB
	ctrl, err := adclient.ObjectVersionAssertionControl(guid, "42")
	if err != nil || ctrl.OID != adclient.ControlOIDAssertion || !ctrl.Criticality {
		t.Fatalf("ObjectVersionAssertionControl = %+v, %v", ctrl, err)
	}
	mutCtrl := adclient.ToMutationControl(ctrl)
	if mutCtrl.OID != ctrl.OID || !mutCtrl.Critical || len(mutCtrl.Value) != len(ctrl.Value) {
		t.Fatalf("ToMutationControl = %+v, want match for %+v", mutCtrl, ctrl)
	}
	mutCtrl.Value[0] ^= 0xff
	if mutCtrl.Value[0] == ctrl.Value[0] {
		t.Fatal("ToMutationControl aliased SearchControl.Value")
	}

	if got := adclient.EscapeDNValue(" #a,b "); got != `\ #a\,b\ ` {
		t.Fatalf("EscapeDNValue = %q", got)
	}
	parent, err := adclient.ParentDN("CN=A,OU=B,DC=example,DC=test")
	if err != nil || parent != "ou=B,dc=example,dc=test" {
		t.Fatalf("ParentDN = (%q, %v)", parent, err)
	}
	formatted := adclient.FormatRDNs([]adclient.RelativeDN{
		{Attributes: []adclient.DNAttribute{{Type: "CN", Value: "A"}}},
		{Attributes: []adclient.DNAttribute{{Type: "DC", Value: "test"}}},
	})
	if formatted != "cn=A,dc=test" {
		t.Fatalf("FormatRDNs = %q", formatted)
	}

	assertErr := adclient.NewResultError(adclient.ResultAssertionFailed, nil)
	if !adclient.IsResultCode(assertErr, adclient.ResultAssertionFailed) {
		t.Fatalf("IsResultCode(ResultAssertionFailed) = false for %v", assertErr)
	}
	critErr := adclient.NewResultError(adclient.ResultUnavailableCriticalExtension, nil)
	if !adclient.IsResultCode(critErr, adclient.ResultUnavailableCriticalExtension) {
		t.Fatalf("IsResultCode(ResultUnavailableCriticalExtension) = false for %v", critErr)
	}
	if adclient.ResultUnavailableCriticalExtension != 12 || adclient.ResultNoSuchAttribute != 16 || adclient.ResultAttributeOrValueExists != 20 || adclient.ResultAssertionFailed != 122 {
		t.Fatalf("unexpected result code values: %d %d %d %d", adclient.ResultUnavailableCriticalExtension, adclient.ResultNoSuchAttribute, adclient.ResultAttributeOrValueExists, adclient.ResultAssertionFailed)
	}
}

func TestIsTransientReplicationError(t *testing.T) {
	t.Parallel()

	for _, err := range []error{
		adclient.NewResultError(adclient.ResultNoSuchObject, nil),
		adclient.NewResultError(adclient.ResultBusy, nil),
		adclient.NewResultError(adclient.ResultUnavailable, nil),
		timeoutNetError{},
		context.DeadlineExceeded,
	} {
		if !adclient.IsTransientReplicationError(err) {
			t.Errorf("IsTransientReplicationError(%v) = false, want true", err)
		}
	}
	for _, err := range []error{
		nil,
		context.Canceled,
		adclient.NewResultError(adclient.ResultInsufficientAccessRights, nil),
		adclient.NewResultError(adclient.ResultInvalidCredentials, nil),
		errors.New("permanent failure"),
	} {
		if adclient.IsTransientReplicationError(err) {
			t.Errorf("IsTransientReplicationError(%v) = true, want false", err)
		}
	}
}

func TestWaitForReplicationConvergesAfterTransientErrors(t *testing.T) {
	t.Parallel()

	var dc1Calls, dc2Calls atomic.Int32
	err := adclient.WaitForReplication(t.Context(), []string{"dc1.example.test", "dc2.example.test"}, 2*time.Second, func(_ context.Context, host string) error {
		switch host {
		case "dc1.example.test":
			if dc1Calls.Add(1) == 1 {
				return adclient.NewResultError(adclient.ResultNoSuchObject, nil)
			}
			return nil
		case "dc2.example.test":
			switch dc2Calls.Add(1) {
			case 1:
				return adclient.NewResultError(adclient.ResultBusy, nil)
			case 2:
				return timeoutNetError{}
			default:
				return nil
			}
		default:
			return errors.New("unexpected host")
		}
	})
	if err != nil {
		t.Fatalf("WaitForReplication: %v", err)
	}
	if dc1Calls.Load() != 2 || dc2Calls.Load() != 3 {
		t.Fatalf("unexpected probe counts: dc1=%d dc2=%d", dc1Calls.Load(), dc2Calls.Load())
	}
}

func TestWaitForReplicationPermanentAndTimeoutErrors(t *testing.T) {
	t.Parallel()

	t.Run("permanent error fails immediately", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		err := adclient.WaitForReplication(t.Context(), []string{"dc1.example.test"}, 2*time.Second, func(_ context.Context, _ string) error {
			calls.Add(1)
			return adclient.NewResultError(adclient.ResultInsufficientAccessRights, nil)
		})
		if !adclient.IsResultCode(err, adclient.ResultInsufficientAccessRights) || calls.Load() != 1 {
			t.Fatalf("err=%v calls=%d", err, calls.Load())
		}
	})

	t.Run("timeout expires on persistent transient error", func(t *testing.T) {
		t.Parallel()
		err := adclient.WaitForReplication(t.Context(), []string{"dc1.example.test"}, 150*time.Millisecond, func(_ context.Context, _ string) error {
			return adclient.NewResultError(adclient.ResultNoSuchObject, nil)
		})
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("err = %v, want context.DeadlineExceeded with timed out message", err)
		}
	})

	t.Run("canceled mid-backoff reports cancellation", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		err := adclient.WaitForReplication(ctx, []string{"dc1.example.test"}, 2*time.Second, func(_ context.Context, _ string) error {
			go func() {
				time.Sleep(20 * time.Millisecond)
				cancel()
			}()
			return adclient.NewResultError(adclient.ResultNoSuchObject, nil)
		})
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("err = %v, want context.Canceled with canceled message", err)
		}
	})

	t.Run("empty hosts succeeds", func(t *testing.T) {
		t.Parallel()
		err := adclient.WaitForReplication(t.Context(), nil, time.Second, func(_ context.Context, _ string) error {
			t.Fatal("probe should not be called")
			return nil
		})
		if err != nil {
			t.Fatalf("WaitForReplication(nil hosts) = %v", err)
		}
	})

	t.Run("invalid arguments", func(t *testing.T) {
		t.Parallel()
		if err := adclient.WaitForReplication(t.Context(), []string{"dc1"}, -time.Second, func(context.Context, string) error { return nil }); err == nil {
			t.Fatal("expected error for negative timeout")
		}
		if err := adclient.WaitForReplication(t.Context(), []string{"dc1"}, time.Second, nil); err == nil {
			t.Fatal("expected error for nil probe")
		}
	})
}
