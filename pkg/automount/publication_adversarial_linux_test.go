//go:build linux

package automount

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublisherProvenanceOnlyUpdate(t *testing.T) {
	p, _, _ := publisherFixture(t, false)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	publishFixture(t, p, g)
	original := identityMap(p.current)
	next := *g
	next.Metadata = append([]UnitMetadata(nil), g.Metadata...)
	next.Metadata[0].Source.EntryDN = "cn=renamed,ou=automount,dc=example,dc=test"
	next.seal = generationHash(&next, true)
	p.fault = func(point string) error {
		if strings.Contains(point, "rename-install:") || strings.Contains(point, "symlink:") {
			t.Fatal("provenance-only update mutated unit namespace", point)
		}
		return nil
	}
	publishFixture(t, p, &next)
	if p.current.Serial != 2 || p.current.Metadata[0].Source.EntryDN != next.Metadata[0].Source.EntryDN {
		t.Fatal("unchanged units retained stale provenance")
	}
	for _, id := range p.current.Identities {
		if original[id.Path] != id {
			t.Fatal("provenance-only update changed unit inode", id.Path)
		}
	}
}

func TestPublisherEmptyDesiredAndWholeGenerationDeferral(t *testing.T) {
	p, _, _ := publisherFixture(t, false)
	_, _, old := renderedFixture(t, "sun", "team", "host:/old")
	publishFixture(t, p, old)
	empty := *old
	empty.Files = nil
	empty.Links = nil
	empty.Metadata = nil
	empty.credentials = nil
	empty.Hash = generationHash(&empty, false)
	empty.seal = generationHash(&empty, true)
	held := errors.New("affected mount remains active")
	p.deps.Guard = PublicationGuardFunc(func(_ context.Context, c PublicationChanges) error {
		if !c.Changed || len(c.Targets) != 1 || c.Targets[0] != "/srv/team" || len(c.RemovedUnits) != 2 {
			t.Fatal("incomplete whole-generation removal guard", c)
		}
		return held
	})
	if _, err := p.Plan(t.Context(), &empty); !errors.Is(err, held) {
		t.Fatal("busy generation not deferred", err)
	}
	assertPublished(t, p, old)
	if p.pending != nil {
		t.Fatal("busy candidate staged private state")
	}
	p.deps.Guard = PublicationGuardFunc(func(context.Context, PublicationChanges) error { return nil })
	publishFixture(t, p, &empty)
	if _, err := os.Lstat(p.physical(p.paths.units) + "/srv-team.mount"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("empty generation retained retired mount", err)
	}
	assertPublished(t, p, &empty)
}

func TestPublisherLateForeignAdditionPreserved(t *testing.T) {
	p, _, _ := publisherFixture(t, false)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	plan, err := p.Plan(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := p.Stage(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	for _, file := range g.Files {
		if file.Name == "srv-team.mount" {
			body = file.Data
		}
	}
	fired := false
	p.fault = func(point string) error {
		if !fired && point == "before:rename-install:srv-team.mount" {
			fired = true
			return os.WriteFile(p.physical(p.paths.units)+"/srv-team.mount", body, 0o600)
		}
		return nil
	}
	if applyErr := tx.Apply(t.Context()); applyErr == nil {
		t.Fatal("identical unowned raced file adopted")
	}
	actual, err := os.ReadFile(p.physical(p.paths.units) + "/srv-team.mount")
	if err != nil || !bytes.Equal(actual, body) {
		t.Fatal("foreign raced file removed", err)
	}
	if p.current.Serial != 0 || p.pending == nil {
		t.Fatal("foreign raced file committed")
	}
}

func TestPublisherLostJournalAndGenesisManifest(t *testing.T) {
	for _, kind := range []string{"journal", "manifest", "missing-manifest", "cleanup-journal"} {
		t.Run(kind, func(t *testing.T) {
			p, _, _ := publisherFixture(t, false)
			_, _, g := renderedFixture(t, "sun", "team", "host:/old")
			plan, err := p.Plan(t.Context(), g)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := p.Stage(t.Context(), plan)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "journal" {
				if removeErr := os.Remove(p.physical(p.paths.state) + "/pending.json"); removeErr != nil {
					t.Fatal(removeErr)
				}
				if _, recoverErr := p.Recover(t.Context()); !errors.Is(recoverErr, ErrRecoveryRequired) {
					t.Fatal("lost pending state silently accepted", recoverErr)
				}
				if _, stateErr := p.State(t.Context()); !errors.Is(stateErr, ErrRecoveryRequired) {
					t.Fatal("lost pending state silently reported", stateErr)
				}
				return
			}
			if applyErr := tx.Apply(t.Context()); applyErr != nil {
				t.Fatal(applyErr)
			}
			point := "before:rename:manifest.json"
			name := "manifest.json"
			if kind == "cleanup-journal" {
				point = "before:delete:pending.json"
				name = "pending.json"
			}
			fired := false
			p.fault = func(at string) error {
				if at == point && !fired {
					fired = true
					if kind == "missing-manifest" {
						return os.Remove(p.physical(p.paths.state) + "/" + name)
					}
					return os.WriteFile(p.physical(p.paths.state)+"/"+name, []byte("external edit"), 0o600)
				}
				return nil
			}
			if commitErr := tx.Commit(t.Context()); commitErr == nil {
				t.Fatal("private edit at commit boundary accepted")
			}
			body, err := os.ReadFile(p.physical(p.paths.state) + "/" + name)
			if kind == "missing-manifest" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("missing genesis manifest silently recreated", err)
				}
				return
			}
			if err != nil || string(body) != "external edit" {
				t.Fatal("private external edit overwritten/deleted", err)
			}
		})
	}
}

func TestPublisherIndependentProcessLock(t *testing.T) {
	if root := os.Getenv("ADBIND_TEST_AUTOMOUNT_LOCK_ROOT"); root != "" {
		paths := publisherPaths{root: root, state: StateDirectory, units: UnitDirectory, mountinfo: "/proc/self/mountinfo", fstab: "/etc/fstab", uid: uint32(os.Geteuid())}
		deps := PublisherDependencies{Guard: PublicationGuardFunc(func(context.Context, PublicationChanges) error { return nil })}
		p, err := openPublisherPaths(t.Context(), deps, paths)
		if p != nil || !errors.Is(err, ErrPublisherBusy) {
			t.Fatal("child acquired parent host lock", err)
		}
		return
	}
	p, paths, _ := publisherFixture(t, false)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestPublisherIndependentProcessLock$", "-test.count=1")
	cmd.Env = append(os.Environ(), "ADBIND_TEST_AUTOMOUNT_LOCK_ROOT="+paths.root)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cross-process contention failed: %s %v", output, err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPublisherLateDropInAndManifestEdits(t *testing.T) {
	for _, kind := range []string{"dropin", "manifest", "journal", "stage-symlink", "stage-hardlink", "stage-swap", "state-swap", "units-swap", "wants-swap", "lock-replacement"} {
		t.Run(kind, func(t *testing.T) {
			p, _, _ := publisherFixture(t, false)
			_, _, g := renderedFixture(t, "sun", "team", "host:/new")
			plan, err := p.Plan(t.Context(), g)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := p.Stage(t.Context(), plan)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "dropin":
				dir := p.physical(p.paths.units) + "/srv-team.mount.d"
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dir+"/external.conf", []byte("[Mount]\nOptions=external\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "manifest", "journal":
				name := "manifest.json"
				if kind == "journal" {
					name = "pending.json"
				}
				if err := os.WriteFile(p.physical(p.paths.state)+"/"+name, []byte("external private edit"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "stage-symlink":
				stageFile := p.physical(p.paths.units) + "/" + stageName(tx.journal.ID) + "/srv-team.mount"
				if err := os.Remove(stageFile); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/dev/null", stageFile); err != nil {
					t.Fatal(err)
				}
			case "stage-hardlink":
				stage := p.physical(p.paths.units) + "/" + stageName(tx.journal.ID)
				if err := os.Link(stage+"/srv-team.mount", stage+"/external-hardlink"); err != nil {
					t.Fatal(err)
				}
			case "state-swap", "units-swap", "wants-swap":
				dir := p.physical(p.paths.state)
				mode := os.FileMode(0o700)
				if kind == "units-swap" {
					dir = p.physical(p.paths.units)
					mode = 0o700
				}
				if kind == "wants-swap" {
					dir = p.physical(p.paths.units) + "/" + WantsDirectory
					mode = 0o700
				}
				if err := os.Rename(dir, dir+".external"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, mode); err != nil {
					t.Fatal(err)
				}
			case "stage-swap":
				stage := p.physical(p.paths.units) + "/" + stageName(tx.journal.ID)
				if err := os.Rename(stage, stage+".external"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(stage, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(stage+"/srv-team.mount", []byte("foreign staged content"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "lock-replacement":
				lock := p.physical(p.paths.state) + "/host.lock"
				if err := os.WriteFile(lock+".external", nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(lock+".external", lock); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Apply(t.Context()); err == nil {
				t.Fatal("late external change was accepted", kind)
			}
			if kind == "stage-symlink" {
				if err := tx.Rollback(t.Context()); !errors.Is(err, ErrRecoveryRequired) || p.pending == nil {
					t.Fatal("altered staging ownership did not retain recovery state", err)
				}
			}
		})
	}
}

func TestPublisherAtomicReplacementRacePreservesExternalBytes(t *testing.T) {
	p, _, _ := publisherFixture(t, false)
	_, _, old := renderedFixture(t, "sun", "team", "host:/old")
	_, _, next := renderedFixture(t, "sun", "team", "host:/new")
	publishFixture(t, p, old)
	plan, err := p.Plan(t.Context(), next)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := p.Stage(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	foreign := []byte("administrator replacement")
	changed := false
	p.fault = func(point string) error {
		if !changed && point == "before:rename-install:srv-team.mount" {
			changed = true
			file := p.physical(p.paths.units) + "/srv-team.mount"
			if writeFileErr := os.WriteFile(file+".external", foreign, 0o600); writeFileErr != nil {
				return writeFileErr
			}
			return os.Rename(file+".external", file)
		}
		return nil
	}
	if ownershipErr := tx.Apply(t.Context()); ownershipErr == nil || !errors.Is(ownershipErr, ErrOwnership) {
		t.Fatal("administrative replacement race was not detected", ownershipErr)
	}
	body, err := os.ReadFile(p.physical(p.paths.units) + "/srv-team.mount")
	if err != nil || !bytes.Equal(body, foreign) {
		t.Fatal("administrative file was overwritten/deleted", err)
	}
	if p.pending == nil {
		t.Fatal("unresolved ownership conflict lost journal")
	}
}

func TestPublisherMountedNoopAndTargetAncestry(t *testing.T) {
	p, _, _ := publisherFixture(t, false)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	publishFixture(t, p, g)
	// Covered target metadata cannot be inspected as a local directory. A
	// healthy no-op must not descend into it; the lifecycle guard owns changes.
	if err := os.Symlink("/remote-unavailable", p.paths.root+"/srv/team"); err != nil {
		t.Fatal(err)
	}
	for _, fs := range []string{"autofs", "nfs"} {
		body := "1 0 0:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / /srv/team rw - " + fs + " source rw\n"
		if err := os.WriteFile(p.physical(p.paths.mountinfo), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		publishFixture(t, p, g)
	}
}

func TestPublisherBootstrapAndStagingSymlinkRefusal(t *testing.T) {
	p, paths, deps := publisherFixture(t, false)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p.physical(paths.state), p.physical(paths.state)+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p.physical(paths.state)+".old", p.physical(paths.state)); err != nil {
		t.Fatal(err)
	}
	if next, err := openPublisherPaths(t.Context(), deps, paths); next != nil || err == nil {
		t.Fatal("state directory symlink accepted", err)
	}
	if os.Geteuid() != 0 {
		if p, err := OpenPublisher(t.Context(), deps); p != nil || err == nil {
			t.Fatal("unprivileged production publisher opened")
		}
	}
}

func TestPublisherVerifierDiagnosticBoundAndArguments(t *testing.T) {
	output := &boundedDiagnostic{}
	if _, err := output.Write(make([]byte, MaxValueBytes+1)); !errors.Is(err, ErrLimit) {
		t.Fatal("verifier output unbounded", err)
	}
	p, _, _ := publisherFixture(t, false)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	plan, err := p.Plan(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := p.Stage(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	stage := p.physical(p.paths.units) + "/" + stageName(tx.journal.ID)
	for _, name := range verificationTargets() {
		if err := os.Symlink("/dev/null", filepath.Join(stage, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := verifyStagedUnits(t.Context(), stage, []string{"srv-team.mount"}); err == nil {
		t.Fatal("native verifier followed fixture symlink")
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Private symlink fixtures are removed, never followed, by bounded cleanup.
	if err := tx.FinishRollback(t.Context()); err != nil && !strings.Contains(err.Error(), "recovery") {
		t.Fatal(err)
	}
}
