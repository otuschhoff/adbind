//go:build linux

package automount

import (
	"context"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
)

type lifecycleHost struct {
	root  string
	units map[string]UnitObservation
	calls []string
	fail  map[string]error
	hook  func(string)
}

type lifecycleFake struct{ h *lifecycleHost }

func (f *lifecycleFake) event(name string) error {
	f.h.calls = append(f.h.calls, name)
	if f.h.hook != nil {
		f.h.hook(name)
	}
	err := f.h.fail[name]
	delete(f.h.fail, name)
	return err
}
func (f *lifecycleFake) Close() error { return f.event("close") }
func (f *lifecycleFake) Inspect(context.Context) (*SystemdView, error) {
	view := &SystemdView{UnitPaths: []string{f.h.root + UnitDirectory}}
	for _, u := range f.h.units {
		if u.LoadState == "loaded" {
			view.Units = append(view.Units, SystemdUnit{Name: u.Name, Where: u.Where, LoadState: u.LoadState, FragmentPath: u.FragmentPath, DropInPaths: slices.Clone(u.DropInPaths)})
		}
	}
	return view, f.event("inspect")
}

func fakeProperties(t *testing.T, root, name string) UnitObservation {
	t.Helper()
	dir, err := os.OpenRoot(root + UnitDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	body, err := dir.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	p, err := expectedProperties(UnitFile{Name: name, Data: body})
	if err != nil {
		t.Fatal(err)
	}
	u := UnitObservation{
		Name: name, Where: p["Where"], What: p["What"], Type: p["Type"], Options: p["Options"], DirectoryMode: 0o755,
		FragmentPath: root + UnitDirectory + "/" + name, LoadState: "loaded", ActiveState: "inactive", SubState: "dead",
	}
	if strings.HasSuffix(name, ".mount") {
		timeout := fixtureDuration(t, p["TimeoutSec"])
		u.TimeoutUSec = timeout.microseconds
		if timeout.isZero {
			u.TimeoutUSec = ^uint64(0)
		}
		return u
	}
	u.IdleUSec = fixtureDuration(t, p["TimeoutIdleSec"]).microseconds
	return u
}

type fixtureTimeout struct {
	microseconds uint64
	isZero       bool
}

func fixtureDuration(t *testing.T, value string) fixtureTimeout {
	t.Helper()
	d, err := time.ParseDuration(value)
	micros := int64(d / time.Microsecond)
	if err != nil || micros < 0 {
		t.Fatalf("invalid fixture duration %q: %v", value, err)
		return fixtureTimeout{}
	}
	return fixtureTimeout{microseconds: uint64(micros), isZero: d == 0}
}

type lifecycleTestManager struct {
	lifecycleFake
	t *testing.T
}

func (f *lifecycleTestManager) Observe(ctx context.Context, names []string, load bool) ([]UnitObservation, error) {
	event := "observe"
	if load {
		event = "load"
	}
	if err := f.event(event); err != nil {
		return nil, err
	}
	var result []UnitObservation
	for _, name := range names {
		u, exists := f.h.units[name]
		if (!exists || u.LoadState == "not-found") && load {
			if _, err := os.Stat(f.h.root + UnitDirectory + "/" + name); err != nil {
				return nil, ErrConflict
			}
			u = fakeProperties(f.t, f.h.root, name)
			f.h.units[name] = u
			exists = true
		}
		if !exists {
			u = UnitObservation{Name: name, LoadState: "not-found", ActiveState: "inactive"}
		}
		u.DropInPaths = slices.Clone(u.DropInPaths)
		result = append(result, u)
	}
	return result, ctx.Err()
}

func (f *lifecycleTestManager) Reload(ctx context.Context) error {
	if err := f.event("reload"); err != nil {
		return err
	}
	entries, err := os.ReadDir(f.h.root + UnitDirectory)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".mount") && !strings.HasSuffix(name, ".automount") {
			continue
		}
		present[name] = true
		u := fakeProperties(f.t, f.h.root, name)
		if old, ok := f.h.units[name]; ok {
			u.ActiveState = old.ActiveState
			u.SubState = old.SubState
			u.JobID = old.JobID
		}
		f.h.units[name] = u
	}
	for name := range f.h.units {
		if !present[name] {
			f.h.units[name] = UnitObservation{Name: name, LoadState: "not-found", ActiveState: "inactive"}
		}
	}
	return ctx.Err()
}

func (f *lifecycleTestManager) StartAutomount(ctx context.Context, name string) error {
	if !strings.HasSuffix(name, ".automount") {
		f.t.Fatal("requested mount start", name)
	}
	if err := f.event("start:" + name); err != nil {
		return err
	}
	u := f.h.units[name]
	u.ActiveState = "active"
	u.SubState = "waiting"
	u.JobID = 0
	f.h.units[name] = u
	return ctx.Err()
}

func (f *lifecycleTestManager) StopAutomount(ctx context.Context, name string) error {
	if !strings.HasSuffix(name, ".automount") {
		f.t.Fatal("requested mount stop", name)
	}
	if err := f.event("stop:" + name); err != nil {
		return err
	}
	u := f.h.units[name]
	u.ActiveState = "inactive"
	u.SubState = "dead"
	u.JobID = 0
	f.h.units[name] = u
	return ctx.Err()
}

func lifecycleFixture(t *testing.T) (*Reconciler, *lifecycleHost, publisherPaths) {
	t.Helper()
	p, paths, _ := publisherFixture(t, false)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	h := &lifecycleHost{root: paths.root, units: map[string]UnitObservation{}, fail: map[string]error{}}
	deps := LifecycleDependencies{
		Verify: func(context.Context, string, []string) error { return nil },
		Manager: func(context.Context) (LifecycleManager, error) {
			h.calls = append(h.calls, "connect")
			return &lifecycleTestManager{lifecycleFake{h}, t}, nil
		},
	}
	r, err := openReconcilerPaths(t.Context(), deps, paths)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	return r, h, paths
}

func reconcileFixture(t *testing.T, r *Reconciler, g *Generation) {
	t.Helper()
	result, err := r.Reconcile(t.Context(), g, nil, true)
	if err != nil || result.State != "applied" || result.DesiredHash != result.PublishedHash {
		t.Fatal(result, err)
	}
}

func countLifecycle(h *lifecycleHost, prefix string) int {
	n := 0
	for _, call := range h.calls {
		if strings.HasPrefix(call, prefix) {
			n++
		}
	}
	return n
}

func mergeLifecycleGenerations(a, b *Generation) *Generation {
	g := *a
	g.Files = append(slices.Clone(a.Files), b.Files...)
	g.Links = append(slices.Clone(a.Links), b.Links...)
	g.Metadata = append(slices.Clone(a.Metadata), b.Metadata...)
	slices.SortFunc(g.Files, func(a, b UnitFile) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(g.Links, func(a, b BootLink) int { return strings.Compare(a.Path, b.Path) })
	slices.SortFunc(g.Metadata, func(a, b UnitMetadata) int { return strings.Compare(a.Where, b.Where) })
	g.Hash = generationHash(&g, false)
	g.seal = generationHash(&g, true)
	return &g
}

func TestLifecycleNoopIdentityHealthAndClose(t *testing.T) {
	r, h, _ := lifecycleFixture(t)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	reconcileFixture(t, r, g)
	if countLifecycle(h, "reload") != 1 || countLifecycle(h, "start:") != 1 || countLifecycle(h, "stop:") != 0 {
		t.Fatal(h.calls)
	}
	h.calls = nil
	var writes []string
	r.publisher.fault = func(point string) error { writes = append(writes, point); return nil }
	reconcileFixture(t, r, g)
	if len(writes) != 0 || countLifecycle(h, "reload")+countLifecycle(h, "start:")+countLifecycle(h, "stop:") != 0 {
		t.Fatal("healthy no-op mutated", writes, h.calls)
	}
	mounted := h.units["srv-team.mount"]
	mounted.ActiveState = "active"
	mounted.What = "normalized-source"
	mounted.Type = "nfs4"
	mounted.Options = "rw,rsize=1048576,clientaddr=192.0.2.1"
	h.units[mounted.Name] = mounted
	reconcileFixture(t, r, g)
	if len(writes) != 0 || countLifecycle(h, "reload")+countLifecycle(h, "start:")+countLifecycle(h, "stop:") != 0 {
		t.Fatal("healthy mounted no-op mutated", h.calls)
	}
	h.units[mounted.Name] = fakeProperties(t, h.root, mounted.Name)
	r.publisher.fault = nil
	next := *g
	next.PolicyHash[0] ^= 1
	next.seal = generationHash(&next, true)
	reconcileFixture(t, r, &next)
	if countLifecycle(h, "reload")+countLifecycle(h, "start:")+countLifecycle(h, "stop:") != 0 {
		t.Fatal("identity-only update changed lifecycle", h.calls)
	}
	a := h.units["srv-team.automount"]
	a.ActiveState = "inactive"
	h.units[a.Name] = a
	reconcileFixture(t, r, &next)
	if countLifecycle(h, "reload") != 0 || countLifecycle(h, "start:") != 1 {
		t.Fatal("unhealthy no-op did not repair trigger without rewrite/reload", h.calls)
	}
	m := h.units["srv-team.mount"]
	m.ActiveState = "failed"
	m.SubState = "failed"
	h.units[m.Name] = m
	a.ActiveState = "inactive"
	h.units[a.Name] = a
	h.calls = nil
	result, err := r.Reconcile(t.Context(), &next, nil, true)
	if err != nil || result.State != "degraded" || countLifecycle(h, "start:") != 0 {
		t.Fatal("mount failure caused trigger repair", result, err, h.calls)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(h.root + UnitDirectory + "/srv-team.mount"); err != nil {
		t.Fatal("close removed committed units", err)
	}
}

func TestLifecycleBusyDefersWholeGeneration(t *testing.T) {
	for _, state := range []string{"active", "activating", "deactivating", "inactive-job", "auto-job"} {
		t.Run(state, func(t *testing.T) {
			r, h, _ := lifecycleFixture(t)
			_, _, old := renderedFixture(t, "sun", "team", "host:/old")
			reconcileFixture(t, r, old)
			_, _, next := renderedFixture(t, "sun", "team", "host:/new")
			_, _, addition := renderedFixture(t, "sun", "other", "host:/other")
			next = mergeLifecycleGenerations(next, addition)
			u := h.units["srv-team.mount"]
			switch state {
			case "inactive-job":
				u.JobID = 4
			case "auto-job":
				a := h.units["srv-team.automount"]
				a.JobID = 7
				h.units[a.Name] = a
			default:
				u.ActiveState = state
			}
			h.units[u.Name] = u
			h.calls = nil
			result, err := r.Reconcile(t.Context(), next, nil, true)
			if !errors.Is(err, ErrPendingActive) || result.State != "pending_active" || !slices.Equal(result.PendingTargets, []string{"/srv/team"}) {
				t.Fatal(result, err)
			}
			if countLifecycle(h, "reload")+countLifecycle(h, "start:")+countLifecycle(h, "stop:") != 0 || r.publisher.pending != nil {
				t.Fatal("busy batch partially changed", h.calls)
			}
			assertPublished(t, r.publisher, old)
			if _, err := os.Stat(h.root + UnitDirectory + "/srv-other.mount"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unrelated addition exposed", err)
			}
		})
	}
}

func TestLifecycleReplacementAndFailureRecovery(t *testing.T) {
	for _, point := range []string{"success", "reload", "start:srv-team.automount", "stop:srv-team.automount", "load"} {
		t.Run(point, func(t *testing.T) {
			r, h, _ := lifecycleFixture(t)
			_, _, old := renderedFixture(t, "sun", "team", "host:/old")
			reconcileFixture(t, r, old)
			_, _, next := renderedFixture(t, "sun", "team", "host:/new")
			h.calls = nil
			injected := errors.New("private failure content")
			if point != "success" {
				h.fail[point] = injected
			}
			result, err := r.Reconcile(t.Context(), next, nil, true)
			if point == "success" {
				if err != nil || result.PublishedHash != next.Hash || countLifecycle(h, "reload") != 1 || countLifecycle(h, "stop:") != 1 || countLifecycle(h, "start:") != 1 {
					t.Fatal(result, err, h.calls)
				}
				return
			}
			if !errors.Is(err, injected) || strings.Contains(err.Error(), injected.Error()) {
				t.Fatal("failure lost/disclosed", err)
			}
			if r.publisher.pending != nil || r.publisher.current.Hash != old.Hash {
				t.Fatal("failed lifecycle committed or left recoverable journal", point, result, err, h.calls)
			}
			assertPublished(t, r.publisher, old)
			if h.units["srv-team.automount"].ActiveState != "active" {
				t.Fatal("old trigger not restored", h.calls)
			}
		})
	}
}

func TestLifecycleAccessRaceAndPartialStartsRetainJournal(t *testing.T) {
	for _, point := range []string{"stop:srv-team.automount", "start:srv-other.automount"} {
		t.Run(point, func(t *testing.T) {
			r, h, _ := lifecycleFixture(t)
			_, _, old := renderedFixture(t, "sun", "team", "host:/old")
			reconcileFixture(t, r, old)
			_, _, next := renderedFixture(t, "sun", "team", "host:/new")
			if strings.HasPrefix(point, "start:") {
				_, _, addition := renderedFixture(t, "sun", "other", "host:/other")
				next = mergeLifecycleGenerations(next, addition)
			}
			fired := false
			h.hook = func(call string) {
				if !fired && call == point {
					fired = true
					u := h.units["srv-team.mount"]
					u.ActiveState = "active"
					h.units[u.Name] = u
					if strings.HasPrefix(point, "start:") {
						h.fail[point] = ErrJobFailed
					}
				}
			}
			result, err := r.Reconcile(t.Context(), next, nil, true)
			if !errors.Is(err, ErrPendingActive) || r.publisher.pending == nil || !result.RecoveryRequired || result.PublishedHash != old.Hash {
				t.Fatal("active race falsely recovered/committed", result, err)
			}
			for _, call := range h.calls {
				if strings.Contains(call, ":") && strings.HasSuffix(call, ".mount") {
					t.Fatal("requested mount job", call)
				}
			}
			h.hook = nil
			u := h.units["srv-team.mount"]
			u.ActiveState = "inactive"
			h.units[u.Name] = u
			if _, err := r.Recover(t.Context()); err != nil {
				t.Fatal(err)
			}
			assertPublished(t, r.publisher, old)
			if r.publisher.pending != nil {
				t.Fatal("safe retry did not finish journal")
			}
		})
	}
}

func TestLifecycleConfirmedScheduledRemoval(t *testing.T) {
	r, h, _ := lifecycleFixture(t)
	_, _, old := renderedFixture(t, "sun", "team", "host:/old")
	reconcileFixture(t, r, old)
	_, _, next := renderedFixture(t, "sun", "other", "host:/other")
	reader := &Reader{sourceHash: next.SourceHash}
	r.deps.Reader = reader
	observation := func() *Snapshot {
		return &Snapshot{Hash: next.SnapshotHash, SourceHash: next.SourceHash, origin: reader, sequence: reader.sequence.Add(1)}
	}
	h.calls = nil
	for _, scheduled := range []bool{true, false, true} {
		result, err := r.Reconcile(t.Context(), next, observation(), scheduled)
		if !errors.Is(err, ErrPendingConfirmation) || result.State != "pending_confirmation" {
			t.Fatal(result, err)
		}
		if countLifecycle(h, "reload")+countLifecycle(h, "stop:")+countLifecycle(h, "start:") != 0 {
			t.Fatal("unconfirmed removal changed manager", h.calls)
		}
	}
	result, err := r.Reconcile(t.Context(), next, observation(), true)
	if err != nil || result.State != "applied" || result.PublishedHash != next.Hash {
		t.Fatal(result, err, h.calls)
	}
	if countLifecycle(h, "reload") != 1 || countLifecycle(h, "stop:srv-team.automount") != 1 {
		t.Fatal("confirmed removal lifecycle incorrect", h.calls)
	}
	if _, err := os.Stat(path.Join(h.root, UnitDirectory, "srv-team.mount")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestLifecycleRestartAndRecoveryReloadFailure(t *testing.T) {
	r, h, paths := lifecycleFixture(t)
	_, _, old := renderedFixture(t, "sun", "team", "host:/old")
	reconcileFixture(t, r, old)
	_, _, next := renderedFixture(t, "sun", "team", "host:/new")
	if err := r.begin(t.Context()); err != nil {
		t.Fatal(err)
	}
	plan, err := r.publisher.Plan(t.Context(), next)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := r.publisher.Stage(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	if quiesceErr := r.quiesce(t.Context(), tx.journal.Old, tx.journal.New, tx.Changes(), false); quiesceErr != nil {
		t.Fatal(quiesceErr)
	}
	r.quiescent = true
	if applyErr := tx.Apply(t.Context()); applyErr != nil {
		t.Fatal(applyErr)
	}
	if endErr := r.end(nil); endErr != nil {
		t.Fatal(endErr)
	}
	if closeErr := r.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	deps := r.deps
	r, err = openReconcilerPaths(t.Context(), deps, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAutomountFixture(t, r)
	h.fail["reload"] = errors.New("recovery reload unavailable")
	if _, err := r.Recover(t.Context()); !errors.Is(err, ErrRecoveryRequired) || r.publisher.pending == nil {
		t.Fatal("recovery reload falsely acknowledged", err)
	}
	if _, err := r.Recover(t.Context()); err != nil {
		t.Fatal("subsequent recovery failed", err)
	}
	assertPublished(t, r.publisher, old)
	if h.units["srv-team.automount"].ActiveState != "active" || r.publisher.pending != nil {
		t.Fatal("restart did not restore trigger")
	}
}
