//go:build linux

package automount

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func openAutomountFixture(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func publisherFixture(t *testing.T, native bool) (*Publisher, publisherPaths, PublisherDependencies) {
	t.Helper()
	root := t.TempDir()
	if err := openAutomountFixture(t, root).Chmod(".", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/etc/systemd/system", "/proc/self", "/srv"} {
		if err := os.MkdirAll(root+dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(root+"/proc/self/mountinfo", []byte("1 0 0:1 / / rw - ext4 /dev/root rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := publisherPaths{root: root, state: StateDirectory, units: UnitDirectory, mountinfo: "/proc/self/mountinfo", fstab: "/etc/fstab", uid: fixtureUID(t)}
	deps := PublisherDependencies{
		Systemd: SystemdReadFunc(func(context.Context) (*SystemdView, error) {
			return &SystemdView{UnitPaths: []string{root + UnitDirectory}}, nil
		}),
		Guard: PublicationGuardFunc(func(context.Context, PublicationChanges) error { return nil }),
	}

	if !native {
		deps.Verify = func(context.Context, string, []string) error { return nil }
	}
	p, err := openPublisherPaths(t.Context(), deps, paths)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	return p, paths, deps
}

func fixtureUID(t *testing.T) uint32 {
	t.Helper()
	uid := int64(os.Geteuid())
	if uid >= 0 && uid <= math.MaxUint32 {
		return uint32(uid)
	}
	t.Fatalf("effective UID cannot be represented in filesystem metadata: %d", uid)
	return 0
}

func TestPublicationReadRetainsMetadataOnCancellation(t *testing.T) {
	p, _, _ := publisherFixture(t, false)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// The lock file has already been created and pinned before reading.
	entry, err := p.read(ctx, p.state, "host.lock", 0o600, 1024)
	if !errors.Is(err, context.Canceled) || !entry.exists || entry.stat.Ino == 0 {
		t.Fatalf("canceled read lost its cause or previously inspected metadata: %+v, %v", entry, err)
	}
	absent, err := p.read(t.Context(), p.state, "absent", 0o600, 1024)
	if absent.exists || err != nil {
		t.Fatalf("absent entry: exists=%v, err=%v", absent.exists, err)
	}
}

func TestPublicationStateDecodeRedactsFields(t *testing.T) {
	var doc manifestDocument
	err := strictJSON([]byte(`{"private-field":1}`), &doc)
	if err == nil || !strings.Contains(err.Error(), "decode publication state") || strings.Contains(err.Error(), "private-field") {
		t.Fatalf("unknown field diagnostic: %v", err)
	}
	err = strictJSON([]byte(`{"Manifest":false}`), &doc)
	var mismatch *json.UnmarshalTypeError
	if !errors.As(err, &mismatch) {
		t.Fatalf("lost JSON type error: %v", err)
	}
}

func publishFixture(t *testing.T, p *Publisher, g *Generation) {
	t.Helper()
	plan, err := p.Plan(t.Context(), g)
	if err != nil {
		t.Fatal("plan:", err)
	}
	tx, err := p.Stage(t.Context(), plan)
	if err != nil {
		t.Fatal("stage:", err)
	}
	if err := tx.Apply(t.Context()); err != nil {
		t.Fatal("apply:", err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal("commit:", err)
	}
}

func assertPublished(t *testing.T, p *Publisher, g *Generation) {
	t.Helper()
	for _, f := range g.Files {
		body, err := os.ReadFile(p.physical(p.paths.units) + "/" + f.Name)
		if err != nil || !bytes.Equal(body, f.Data) {
			t.Fatal("published bytes differ:", f.Name, err)
		}
		info, err := os.Lstat(p.physical(p.paths.units) + "/" + f.Name)
		if err != nil || info.Mode() != 0o644 {
			t.Fatal("published mode differs", err)
		}
	}
	for _, l := range g.Links {
		link, err := os.Readlink(p.physical(p.paths.units) + "/" + WantsDirectory + "/" + filepath.Base(l.Path))
		if err != nil || link != l.Target {
			t.Fatal("published link differs", err)
		}
	}
	if err := p.verifyOwned(t.Context(), p.current); err != nil {
		t.Fatal("durable ownership differs", err)
	}
}

func TestPublisherLifecycleNoopCloseAndSourceSwitch(t *testing.T) {
	p, paths, deps := publisherFixture(t, false)
	_, _, g := renderedFixture(t, "sun", "team", "host:/old")
	publishFixture(t, p, g)
	assertPublished(t, p, g)
	state, err := p.State(t.Context())
	if err != nil || state.Serial != 1 || state.Pending {
		t.Fatal(state, err)
	}
	var points []string
	p.fault = func(point string) error { points = append(points, point); return nil }
	publishFixture(t, p, g)
	if len(points) != 0 {
		t.Fatal("no-op wrote persistent state or units", points)
	}
	p.fault = nil
	if closeErr := p.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	p, err = openPublisherPaths(t.Context(), deps, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAutomountFixture(t, p)
	assertPublished(t, p, g)
	// A source-only change commits ownership identity without touching units.
	next := *g
	next.PolicyHash[0] ^= 1
	next.seal = generationHash(&next, true)
	publishFixture(t, p, &next)
	state, err = p.State(t.Context())
	if err != nil || state.Serial != 2 || state.PolicyHash != next.PolicyHash {
		t.Fatal("source-only switch lost identity", state, err)
	}
	assertPublished(t, p, g)
}

func TestPublisherReplaceRemoveAndCrashRecovery(t *testing.T) {
	for _, kind := range []string{"replace", "remove-add"} {
		t.Run(kind, func(t *testing.T) {
			p, paths, deps := publisherFixture(t, false)
			_, _, old := renderedFixture(t, "sun", "team", "host:/old")
			key := "team"
			if kind == "remove-add" {
				key = "new"
			}
			_, _, next := renderedFixture(t, "sun", key, "host:/new")
			publishFixture(t, p, old)
			oldIDs := slices.Clone(p.current.Identities)
			plan, err := p.Plan(t.Context(), next)
			if err != nil {
				t.Fatal(err)
			}
			if !plan.Changes.Changed || kind == "remove-add" && len(plan.Changes.RemovedUnits) != 2 {
				t.Fatal("incomplete whole-generation changes")
			}
			tx, err := p.Stage(t.Context(), plan)
			if err != nil {
				t.Fatal(err)
			}
			if commitErr := tx.Commit(t.Context()); !errors.Is(commitErr, ErrRecoveryRequired) {
				t.Fatal("commit before publication succeeded", commitErr)
			}
			if applyErr := tx.Apply(t.Context()); applyErr != nil {
				t.Fatal(applyErr)
			}
			// Close never restores units; unfinished work remains journaled.
			if publisherCloseErr := p.Close(); publisherCloseErr != nil {
				t.Fatal(publisherCloseErr)
			}
			p, err = openPublisherPaths(t.Context(), deps, paths)
			if err != nil {
				t.Fatal(err)
			}
			defer closeAutomountFixture(t, p)
			tx, err = p.Recover(t.Context())
			if err != nil || tx == nil {
				t.Fatal("pending transaction lost", err)
			}
			if err := tx.Rollback(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := tx.FinishRollback(t.Context()); err != nil {
				t.Fatal(err)
			}
			assertPublished(t, p, old)
			if !slices.Equal(oldIDs, p.current.Identities) {
				t.Fatal("rollback replaced original inode ownership")
			}
			publishFixture(t, p, next)
			assertPublished(t, p, next)
			for _, f := range old.Files {
				if key != "team" {
					if _, err := os.Lstat(p.physical(paths.units) + "/" + f.Name); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("removed unit remained", err)
					}
				}
			}
		})
	}
}

func TestPublisherLockAndOwnershipLoss(t *testing.T) {
	for _, kind := range []string{"file-edit", "file-same-bytes-new-inode", "link-edit", "lock-unlink", "state-directory-swap", "unit-symlink", "hard-link"} {
		t.Run(kind, func(t *testing.T) {
			p, paths, deps := publisherFixture(t, false)
			_, _, g := renderedFixture(t, "sun", "team", "host:/old")
			publishFixture(t, p, g)
			if other, err := openPublisherPaths(t.Context(), deps, paths); other != nil || !errors.Is(err, ErrPublisherBusy) {
				t.Fatal("second publisher acquired host lock", err)
			}
			file := p.physical(paths.units) + "/" + g.Files[0].Name
			switch kind {
			case "file-edit":
				if err := os.WriteFile(file, []byte("external"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "file-same-bytes-new-inode":
				if err := os.WriteFile(file+".external", g.Files[0].Data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(file+".external", file); err != nil {
					t.Fatal(err)
				}
			case "link-edit":
				link := p.physical(paths.units) + "/" + WantsDirectory + "/" + filepath.Base(g.Links[0].Path)
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/external", link); err != nil {
					t.Fatal(err)
				}
			case "lock-unlink":
				if err := os.Remove(p.physical(paths.state) + "/host.lock"); err != nil {
					t.Fatal(err)
				}
			case "state-directory-swap":
				if err := os.Rename(p.physical(paths.state), p.physical(paths.state)+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(p.physical(paths.state), 0o700); err != nil {
					t.Fatal(err)
				}
			case "unit-symlink":
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/dev/null", file); err != nil {
					t.Fatal(err)
				}
			case "hard-link":
				if err := os.Link(file, file+".alias"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.Plan(t.Context(), g); err == nil {
				t.Fatal("ownership loss was silently accepted")
			}
		})
	}
}

func TestPublisherUnownedIdenticalFileAndGuardRechecks(t *testing.T) {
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
	file := p.physical(p.paths.units) + "/" + g.Files[0].Name
	if writeFileErr := os.WriteFile(file, g.Files[0].Data, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	if applyErr := tx.Apply(t.Context()); applyErr == nil {
		t.Fatal("identical unowned file adopted after staging")
	}
	units := openAutomountFixture(t, p.physical(p.paths.units))
	body, err := units.ReadFile(g.Files[0].Name)
	if err != nil || !bytes.Equal(body, g.Files[0].Data) {
		t.Fatal("external file was overwritten or deleted", err)
	}
	p2, _, _ := publisherFixture(t, false)
	plan, err = p2.Plan(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	tx, err = p2.Stage(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	blocked := errors.New("affected mount became busy")
	p2.deps.Guard = PublicationGuardFunc(func(context.Context, PublicationChanges) error { return blocked })
	if err := tx.Apply(t.Context()); !errors.Is(err, blocked) {
		t.Fatal("guard was not rechecked before exposure", err)
	}
	for _, f := range g.Files {
		if _, err := os.Lstat(p2.physical(p2.paths.units) + "/" + f.Name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("busy generation partially exposed")
		}
	}
	if err := tx.Rollback(t.Context()); err == nil {
		t.Fatal("rollback bypassed active-state guard")
	}
}

func TestPublisherPrivateManifestValidation(t *testing.T) {
	for _, kind := range []string{"missing", "corrupt", "unknown", "duplicate", "checksum", "permissions", "symlink", "journal-corrupt"} {
		t.Run(kind, func(t *testing.T) {
			p, paths, deps := publisherFixture(t, false)
			state := openAutomountFixture(t, p.physical(paths.state))
			const manifest = "manifest.json"
			body, err := state.ReadFile(manifest)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "missing":
				err = state.Remove(manifest)
			case "corrupt":
				err = state.WriteFile(manifest, []byte("{"), 0o600)
			case "unknown":
				err = state.WriteFile(manifest, append([]byte(`{"Unknown":1,`), body[1:]...), 0o600)
			case "duplicate":
				err = state.WriteFile(manifest, []byte(`{"Manifest":{},"Manifest":{},"Checksum":[]}`), 0o600)
			case "checksum":
				var doc manifestDocument
				if unmarshalErr := json.Unmarshal(body, &doc); unmarshalErr != nil {
					t.Fatal(unmarshalErr)
				}
				doc.Checksum = sha256.Sum256([]byte("wrong"))
				body, _ = json.Marshal(doc)
				err = state.WriteFile(manifest, body, 0o600)
			case "permissions":
				err = state.Chmod(manifest, 0o644)
			case "symlink":
				if err = state.Remove(manifest); err == nil {
					err = state.Symlink("/dev/null", manifest)
				}
			case "journal-corrupt":
				err = state.WriteFile("pending.json", []byte("invalid"), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			if next, err := openPublisherPaths(t.Context(), deps, paths); next != nil || err == nil {
				t.Fatal("invalid durable state was accepted", kind, err)
			}
		})
	}
}

func TestPublisherNativeVerifierAndCancellation(t *testing.T) {
	if _, err := os.Stat("/usr/bin/systemd-analyze"); err != nil {
		t.Skip("native verifier unavailable")
	}
	p, _, _ := publisherFixture(t, true)
	_, _, g := renderedFixture(t, "sun", "space %key", "host:/export")
	publishFixture(t, p, g)
	assertPublished(t, p, g)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Plan(ctx, g); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled plan was accepted", err)
	}
}

func TestPublisherPreflightMountsFstabAndTargets(t *testing.T) {
	for _, kind := range []string{"mount", "autofs-ancestor", "fstab", "fstab-auto-parent", "target-symlink", "target-writable", "empty-inventory", "malformed-inventory"} {
		t.Run(kind, func(t *testing.T) {
			p, _, _ := publisherFixture(t, false)
			_, _, g := renderedFixture(t, "sun", "team", "host:/old")
			switch kind {
			case "mount", "autofs-ancestor":
				target, fs := "/srv/team", "nfs"
				if kind == "autofs-ancestor" {
					target, fs = "/srv", "autofs"
				}
				body := "1 0 0:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / " + target + " rw - " + fs + " source rw\n"
				if err := os.WriteFile(p.physical(p.paths.mountinfo), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			case "fstab", "fstab-auto-parent":
				target, options := "/srv/team", "defaults"
				if kind == "fstab-auto-parent" {
					target, options = "/srv", "x-systemd.automount"
				}
				if err := os.WriteFile(p.physical(p.paths.fstab), []byte("host:/export "+target+" nfs "+options+" 0 0\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "target-symlink":
				if err := os.Symlink(p.paths.root, p.paths.root+"/srv/team"); err != nil {
					t.Fatal(err)
				}
			case "target-writable":
				fixture := openAutomountFixture(t, p.paths.root)
				if err := fixture.Mkdir("srv/team", 0o700); err != nil {
					t.Fatal(err)
				}
				if err := fixture.Chmod("srv/team", 0o777); err != nil {
					t.Fatal(err)
				}
			case "empty-inventory":
				if err := os.WriteFile(p.physical(p.paths.mountinfo), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			case "malformed-inventory":
				if err := os.WriteFile(p.physical(p.paths.mountinfo), []byte("bad\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.Plan(t.Context(), g); err == nil {
				t.Fatal("unsafe publication preflight accepted", kind)
			}
			for _, f := range g.Files {
				if _, err := os.Lstat(p.physical(p.paths.units) + "/" + f.Name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("preflight exposed unit")
				}
			}
			if _, err := os.Lstat(p.paths.root + "/srv/team"); kind != "target-symlink" && kind != "target-writable" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("compiler/publisher created a target")
			}
		})
	}
	if target, err := unescapeMountPath(`/srv/a\040b\134c`); err != nil || target != "/srv/a b\\c" {
		t.Fatal("standard mount path escapes lost", target, err)
	}
	for _, body := range []string{"bad", "host:/export relative nfs defaults", "host:/e /srv/../team nfs defaults"} {
		if _, err := parseFstab(t.Context(), []byte(body)); err == nil {
			t.Fatal("invalid fstab accepted")
		}
	}
}

func TestPublisherCredentialRevalidationAndImmutablePlan(t *testing.T) {
	p, _, _ := publisherFixture(t, false)
	_, _, g := renderedFixture(t, "sun", "team", "-fstype=cifs,credentials=/etc/adbind/mount-credentials/host ://host/share")
	count := 0
	p.credentials = func(context.Context, string) error { count++; return nil }
	plan, err := p.Plan(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	tampered := *plan
	tampered.Changes.Targets = []string{"/tampered"}
	if _, stageErr := p.Stage(t.Context(), &tampered); stageErr == nil {
		t.Fatal("mutated public plan accepted")
	}
	tx, err := p.Stage(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	p.credentials = func(context.Context, string) error { return unix.EACCES }
	if err := tx.Apply(t.Context()); !errors.Is(err, ErrCredentials) {
		t.Fatal("credentials not revalidated before publication", err)
	}
	if count != 1 {
		t.Fatal("unexpected credential reads")
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tx.FinishRollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(g.Files[1].Name, "credentials") {
		t.Fatal("credentials leaked into identity")
	}
}
