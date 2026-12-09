//go:build linux

package automount

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLifecycleProductionRequiresRootAndClosedRejects(t *testing.T) {
	if os.Geteuid() != 0 {
		if r, err := OpenReconciler(t.Context(), LifecycleDependencies{}); r != nil || err == nil {
			t.Fatal("unprivileged production reconciler opened", err)
		}
	}
	r, _, _ := lifecycleFixture(t)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	if _, err := r.Reconcile(t.Context(), g, nil, true); !errors.Is(err, ErrOwnership) {
		t.Fatal("closed reconciler accepted work", err)
	}
}

func TestLifecyclePreparedJournalPrecedesStopsAndCommittedUncertainty(t *testing.T) {
	r, h, _ := lifecycleFixture(t)
	_, _, old := renderedFixture(t, "sun", "team", "host:/old")
	reconcileFixture(t, r, old)
	_, _, next := renderedFixture(t, "sun", "team", "host:/new")
	h.calls = nil
	h.hook = func(call string) {
		if call == "stop:srv-team.automount" {
			j, _, err := r.publisher.loadJournal(t.Context())
			if err != nil || j == nil || !j.Verified || j.Exposed {
				t.Fatal("trigger stopped without durable verified pre-exposure journal", j, err)
			}
		}
	}
	fired := false
	r.publisher.fault = func(point string) error {
		if !fired && point == "before:delete:pending.json" {
			fired = true
			return unix.ENOSPC
		}
		return nil
	}
	result, err := r.Reconcile(t.Context(), next, nil, true)
	if !errors.Is(err, unix.ENOSPC) || result.PublishedHash != next.Hash || result.RecoveryRequired {
		t.Fatal("committed uncertainty incorrectly rolled back or hidden", result, err)
	}
	assertPublished(t, r.publisher, next)
	if countLifecycle(h, "reload") != 1 || countLifecycle(h, "stop:srv-team.automount") != 1 || h.units["srv-team.automount"].ActiveState != "active" {
		t.Fatal("committed cleanup failure rolled back lifecycle", h.calls)
	}
}

func TestLifecycleCancellationRestoresWithDetachedRecovery(t *testing.T) {
	r, h, _ := lifecycleFixture(t)
	_, _, old := renderedFixture(t, "sun", "team", "host:/old")
	reconcileFixture(t, r, old)
	_, _, next := renderedFixture(t, "sun", "team", "host:/new")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fired := false
	h.hook = func(call string) {
		if call == "reload" && !fired {
			fired = true
			cancel()
		}
	}
	if _, err := r.Reconcile(ctx, next, nil, true); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	assertPublished(t, r.publisher, old)
	if r.publisher.pending != nil || h.units["srv-team.automount"].ActiveState != "active" {
		t.Fatal("cancellation suppressed safe recovery")
	}
}

func TestLifecyclePartialStartsAreStoppedBeforeRollback(t *testing.T) {
	r, h, _ := lifecycleFixture(t)
	_, _, old := renderedFixture(t, "sun", "team", "host:/old")
	reconcileFixture(t, r, old)
	_, _, next := renderedFixture(t, "sun", "team", "host:/new")
	_, _, other := renderedFixture(t, "sun", "other", "host:/other")
	next = mergeLifecycleGenerations(next, other)
	h.calls = nil
	h.fail["start:srv-team.automount"] = ErrJobFailed
	if _, err := r.Reconcile(t.Context(), next, nil, true); !errors.Is(err, ErrJobFailed) {
		t.Fatal(err)
	}
	assertPublished(t, r.publisher, old)
	if countLifecycle(h, "stop:srv-other.automount") != 1 || r.publisher.pending != nil {
		t.Fatal("introduced trigger not quiesced during recovery", h.calls)
	}
	if h.units["srv-other.automount"].LoadState != "not-found" {
		t.Fatal("introduced definition left loaded")
	}
}

func TestLifecycleJobReplyLossAndRecoveryReconnectFailure(t *testing.T) {
	for _, kind := range []string{"accepted-reply-lost", "reconnect-fails"} {
		t.Run(kind, func(t *testing.T) {
			r, h, _ := lifecycleFixture(t)
			_, _, g := renderedFixture(t, "sun", "team", "host:/old")
			busError := errors.New("bus reply unavailable")
			h.fail["start:srv-team.automount"] = busError
			h.hook = func(call string) {
				if call == "start:srv-team.automount" {
					u := h.units["srv-team.automount"]
					u.ActiveState = "active"
					h.units[u.Name] = u
					if kind == "reconnect-fails" {
						r.deps.Manager = func(context.Context) (LifecycleManager, error) { return nil, busError }
					}
				}
			}
			_, err := r.Reconcile(t.Context(), g, nil, true)
			if !errors.Is(err, busError) {
				t.Fatal("accepted job reply failure lost", err)
			}
			if kind == "accepted-reply-lost" {
				if r.publisher.pending != nil || countLifecycle(h, "stop:srv-team.automount") != 1 || r.publisher.current.Serial != 0 {
					t.Fatal("accepted unknown job not observed and safely rolled back", h.calls, err)
				}
			} else if !errors.Is(err, ErrRecoveryRequired) || r.publisher.pending == nil {
				t.Fatal("reconnect failure falsely recovered", err)
			}
		})
	}
}

func TestLifecycleEffectiveDriftAndFinalHealthCannotCommit(t *testing.T) {
	for _, kind := range []string{"fragment", "dropin", "options", "mode", "timeout", "post-start-inactive"} {
		t.Run(kind, func(t *testing.T) {
			r, h, _ := lifecycleFixture(t)
			_, _, g := renderedFixture(t, "sun", "team", "host:/old")
			changed := false
			h.hook = func(call string) {
				if changed {
					return
				}
				if kind == "post-start-inactive" {
					if call == "observe" && countLifecycle(h, "start:") == 1 {
						// First post-job observation sees inactive: no success-shaped
						// acknowledgement is allowed without actual activation.
						u := h.units["srv-team.automount"]
						u.ActiveState = "inactive"
						h.units[u.Name] = u
						changed = true
					}
					return
				}
				if call != "load" {
					return
				}
				u := h.units["srv-team.mount"]
				switch kind {
				case "fragment":
					u.FragmentPath = "/foreign/srv-team.mount"
				case "dropin":
					u.DropInPaths = []string{"/foreign/custom.conf"}
				case "options":
					u.Options = "foreign"
				case "mode":
					u.DirectoryMode = 0o777
				case "timeout":
					u.TimeoutUSec++
				}
				h.units[u.Name] = u
				changed = true
			}
			if result, err := r.Reconcile(t.Context(), g, nil, true); err == nil || result.PublishedHash == g.Hash {
				t.Fatal("effective drift falsely committed", kind, result, err)
			}
		})
	}
}

func TestLifecycleRecoveryNeverStopsForeignArtifact(t *testing.T) {
	r, h, _ := lifecycleFixture(t)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	if err := r.begin(t.Context()); err != nil {
		t.Fatal(err)
	}
	plan, err := r.publisher.Plan(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.publisher.Stage(t.Context(), plan); err != nil {
		t.Fatal(err)
	}
	file := h.root + UnitDirectory + "/srv-team.automount"
	for _, f := range g.Files {
		if f.Name == "srv-team.automount" {
			if err := os.WriteFile(file, f.Data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	u := fakeProperties(t, h.root, "srv-team.automount")
	u.ActiveState = "active"
	h.units[u.Name] = u
	if err := r.end(nil); err != nil {
		t.Fatal(err)
	}
	h.calls = nil
	if _, err := r.Recover(t.Context()); !errors.Is(err, ErrOwnership) || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("foreign artifact adopted during recovery", err)
	}
	for _, call := range h.calls {
		if strings.HasPrefix(call, "stop:") {
			t.Fatal("foreign trigger stopped", h.calls)
		}
	}
	if r.publisher.pending == nil {
		t.Fatal("foreign artifact lost recovery evidence")
	}
}
