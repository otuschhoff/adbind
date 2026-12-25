//go:build linux

package automount

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLivePlanReadOnlyDiffAndBusyTargets(t *testing.T) {
	r, h, paths := lifecycleFixture(t)
	_, _, old := renderedFixture(t, "rfc2307bis", "data", "host:/old")
	reconcileFixture(t, r, old)
	before := treeDigest(t, paths.root)
	h.calls = nil
	_, _, changed := renderedFixture(t, "rfc2307bis", "data", "host:/new")
	name := old.Metadata[0].MountUnit
	u := h.units[name]
	u.ActiveState = "active"
	h.units[name] = u
	result, err := livePlanPaths(t.Context(), changed, r.deps.Manager, paths)
	if err != nil || len(result.Changes) != 1 || len(result.PendingTargets) != 1 || result.DesiredHash != hashText(changed.Hash) || result.AppliedHash != hashText(old.Hash) {
		t.Fatal(result, err)
	}
	if !slices.Equal(before, treeDigest(t, paths.root)) || countLifecycle(h, "reload")+countLifecycle(h, "start:")+countLifecycle(h, "stop:")+countLifecycle(h, "load") != 0 {
		t.Fatal("live planning mutated disk or manager", h.calls)
	}
}

func treeDigest(t *testing.T, root string) []string {
	t.Helper()
	rooted, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := rooted.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	var result []string
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := rooted.Lstat(relative)
		if err != nil {
			return err
		}
		value := path + ":" + info.Mode().String()
		if entry.Type()&os.ModeSymlink != 0 {
			link, err := rooted.Readlink(relative)
			if err != nil {
				return err
			}
			value += ":" + link
		} else if !entry.IsDir() {
			body, err := rooted.ReadFile(relative)
			if err != nil {
				return err
			}
			value += ":" + string(body)
		}
		result = append(result, value)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestLivePlanWithoutPrivateStateDoesNotBootstrap(t *testing.T) {
	r, h, paths := lifecycleFixture(t)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	// Use a separate absent private directory, not a configurable production path.
	paths.state = "/var/lib/adbind/absent-plan-state"
	_, _, g := renderedFixture(t, "rfc2307bis", "data", "host:/export")
	before := treeDigest(t, paths.root)
	result, err := livePlanPaths(t.Context(), g, r.deps.Manager, paths)
	if err != nil || len(result.Additions) != 2 || result.AppliedHash != "" {
		t.Fatal(result, err)
	}
	if !slices.Equal(before, treeDigest(t, paths.root)) || countLifecycle(h, "reload")+countLifecycle(h, "load") != 0 {
		t.Fatal("plan bootstrapped private state or loaded units")
	}
}

func TestCleanupRecoversPreparedJournalBeforeRemoval(t *testing.T) {
	r, h, paths := lifecycleFixture(t)
	_, _, old := renderedFixture(t, "rfc2307bis", "data", "host:/old")
	reconcileFixture(t, r, old)
	_, _, next := renderedFixture(t, "rfc2307bis", "data", "host:/next")
	if err := r.begin(t.Context()); err != nil {
		t.Fatal(err)
	}
	plan, err := r.publisher.Plan(t.Context(), next)
	if err != nil {
		t.Fatal(err)
	}
	if _, stageErr := r.publisher.Stage(t.Context(), plan); stageErr != nil {
		t.Fatal(stageErr)
	}
	if endErr := r.end(nil); endErr != nil {
		t.Fatal(endErr)
	}
	if closeErr := r.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	h.calls = nil
	result, err := cleanupPaths(t.Context(), r.deps, paths)
	if err != nil || result.State != "clean" || result.ChangedUnits != 2 {
		t.Fatal(result, err, h.calls)
	}
	if _, err := os.Stat(paths.root + paths.state + "/pending.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cleanup retained journal", err)
	}
}

func TestCleanupPreflightsWholeOwnedSetAndPreservesResources(t *testing.T) {
	for _, refusal := range []string{"busy", "unowned", "daemon", "none"} {
		t.Run(refusal, func(t *testing.T) {
			r, h, paths := lifecycleFixture(t)
			_, _, g := renderedFixture(t, "rfc2307bis", "data", "host:/export")
			reconcileFixture(t, r, g)
			target := paths.root + g.Metadata[0].Where
			if err := os.MkdirAll(target, 0o700); err != nil {
				t.Fatal(err)
			}

			credential := paths.root + "/srv/keep.credentials"
			if err := os.WriteFile(credential, []byte("synthetic-preserve"), 0o600); err != nil {
				t.Fatal(err)
			}
			h.calls = nil
			if refusal == "busy" {
				u := h.units[g.Metadata[0].MountUnit]
				u.ActiveState = "active"
				h.units[u.Name] = u
			}
			if refusal == "unowned" {
				file := paths.root + g.Files[0].Path
				if err := os.WriteFile(file, []byte("foreign"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if refusal != "daemon" {
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before := treeDigest(t, paths.root)
			result, err := cleanupPaths(t.Context(), r.deps, paths)
			if refusal != "none" {
				expected := map[string]error{"busy": ErrPendingActive, "unowned": ErrOwnership, "daemon": ErrPublisherBusy}[refusal]
				if !errors.Is(err, expected) || countLifecycle(h, "stop:")+countLifecycle(h, "reload") != 0 || !slices.Equal(before, treeDigest(t, paths.root)) {
					t.Fatal("unsafe cleanup refusal", result, err, h.calls)
				}
				return
			}
			if err != nil || result.State != "clean" || result.ChangedUnits != 2 || countLifecycle(h, "reload") != 1 || countLifecycle(h, "stop:") != 1 || countLifecycle(h, "start:") != 0 {
				t.Fatal("cleanup did not remove exact generation", result, err, h.calls)
			}
			for _, f := range g.Files {
				if _, statErr := os.Stat(paths.root + f.Path); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("owned file remains", statErr)
				}
			}
			for _, path := range []string{target, credential} {
				if _, resourceStatErr := os.Stat(path); resourceStatErr != nil {
					t.Fatal("cleanup removed non-unit resource", resourceStatErr)
				}
			}
			h.calls = nil
			result, err = cleanupPaths(t.Context(), r.deps, paths)
			if err != nil || result.ChangedUnits != 0 || countLifecycle(h, "reload")+countLifecycle(h, "stop:") != 0 {
				t.Fatal("repeated cleanup was not a no-op", result, err, h.calls)
			}
		})
	}
}

func TestAutomountAdminNilAndCanceledContextGuards(t *testing.T) {
	var nilCtx context.Context
	if err := CheckRuntimeAuthority(nilCtx); err == nil {
		t.Fatal("expected error for nil context in CheckRuntimeAuthority")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := CheckRuntimeAuthority(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("CheckRuntimeAuthority(canceled) = %v, want context.Canceled", err)
	}
	if _, err := openInspectionPublisher(nilCtx, publisherPaths{}); err == nil {
		t.Fatal("expected error for nil context in openInspectionPublisher")
	}
	if _, err := openInspectionPublisher(canceled, publisherPaths{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("openInspectionPublisher(canceled) = %v, want context.Canceled", err)
	}
	if _, err := livePlanPaths(nilCtx, nil, nil, publisherPaths{}); err == nil {
		t.Fatal("expected error for nil context in livePlanPaths")
	}
	if _, err := livePlanPaths(t.Context(), nil, nil, publisherPaths{}); err == nil {
		t.Fatal("expected error for nil opener in livePlanPaths")
	}
}
