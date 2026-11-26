//go:build linux

package automount

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func collisionFixture(t *testing.T) (*CollisionChecker, *Generation, *SystemdView, Ownership) {
	t.Helper()
	_, _, g := renderedFixture(t, "sun", "team", "-rw host:/export")
	dir := t.TempDir()
	view := &SystemdView{UnitPaths: []string{dir}}
	checker := &CollisionChecker{UnitDirectory: dir, Systemd: SystemdReadFunc(func(context.Context) (*SystemdView, error) { return view, nil })}
	owned := Ownership{Files: make(map[string][32]byte), Links: make(map[string]string)}
	return checker, g, view, owned
}

func installOwned(t *testing.T, c *CollisionChecker, g *Generation, view *SystemdView, owned Ownership) {
	t.Helper()
	root := openAutomountFixture(t, c.UnitDirectory)
	for _, file := range g.Files {
		path := filepath.Join(c.UnitDirectory, file.Name)
		if err := root.WriteFile(file.Name, file.Data, 0o644); err != nil {
			t.Fatal(err)
		}
		owned.Files[path] = file.Hash
		view.Units = append(view.Units, SystemdUnit{Name: file.Name, Where: g.Metadata[0].Where, LoadState: "loaded", FragmentPath: path})
	}
	dir := filepath.Join(c.UnitDirectory, WantsDirectory)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, link := range g.Links {
		p := filepath.Join(dir, filepath.Base(link.Path))
		if err := os.Symlink(link.Target, p); err != nil {
			t.Fatal(err)
		}
		owned.Links[p] = link.Target
	}
}

func TestCollisionEmptyAndExactPrivateOwnership(t *testing.T) {
	c, g, view, owned := collisionFixture(t)
	if err := c.Check(t.Context(), g, owned); err != nil {
		t.Fatal("empty complete inspection rejected", err)
	}
	installOwned(t, c, g, view, owned)
	before, err := os.ReadDir(c.UnitDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if checkErr := c.Check(t.Context(), g, owned); checkErr != nil {
		t.Fatal("unchanged owned units rejected", checkErr)
	}
	after, err := os.ReadDir(c.UnitDirectory)
	if err != nil || len(before) != len(after) {
		t.Fatal("read-only checker modified unit directory", err)
	}
	for _, f := range g.Files {
		content, err := os.ReadFile(filepath.Join(c.UnitDirectory, f.Name))
		if err != nil || sha256.Sum256(content) != f.Hash {
			t.Fatal("inspection changed published bytes", err)
		}
	}
	if err := c.Check(t.Context(), g, Ownership{}); !errors.Is(err, ErrConflict) {
		t.Fatal("byte-identical header-bearing unowned files were adopted", err)
	}
	delete(owned.Links, filepath.Join(c.UnitDirectory, WantsDirectory, filepath.Base(g.Links[0].Path)))
	if err := c.Check(t.Context(), g, owned); !errors.Is(err, ErrConflict) {
		t.Fatal("unowned boot link accepted", err)
	}
}

func TestCollisionLoadPathsMasksAndDropIns(t *testing.T) {
	for _, name := range []string{
		"srv-team.mount", "srv-team.automount", "srv.automount", "srv-team-child.automount", "srv-team-child.mount",
		"srv-team.mount.d/custom.conf", "srv-.mount.d/custom.conf", "mount.d/custom.conf",
		"srv-team.automount.d/custom.conf", "srv-.automount.d/custom.conf", "automount.d/custom.conf",
	} {
		t.Run(name, func(t *testing.T) {
			c, g, view, owned := collisionFixture(t)
			other := t.TempDir()
			view.UnitPaths = append(view.UnitPaths, other)
			p := filepath.Join(other, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("[Unit]\nDescription=Administrator unit\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := c.Check(t.Context(), g, owned); !errors.Is(err, ErrConflict) {
				t.Fatal("alternate load path collision missed", err)
			}
		})
	}
	for _, target := range []string{"/dev/null", "other.mount", "/nonexistent/unit.mount"} {
		t.Run("mask-or-alias-"+target, func(t *testing.T) {
			c, g, _, owned := collisionFixture(t)
			if err := os.Symlink(target, filepath.Join(c.UnitDirectory, "srv-team.mount")); err != nil {
				t.Fatal(err)
			}
			if err := c.Check(t.Context(), g, owned); !errors.Is(err, ErrConflict) {
				t.Fatal("unowned mask/alias accepted", err)
			}
		})
	}
	c, g, view, owned := collisionFixture(t)
	for _, name := range []string{"srv.mount", "srv-teammate.automount", "srv-teammate-extra.mount", "srv-other.mount", "unrelated.mount.d/custom.conf", "mount.d/README"} {
		p := filepath.Join(c.UnitDirectory, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("unrelated"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	view.Units = []SystemdUnit{{Name: "srv.mount", Where: "/srv", LoadState: "loaded", FragmentPath: "/other/srv.mount"}}
	if err := c.Check(t.Context(), g, owned); err != nil {
		t.Fatal("ordinary parent filesystem or unrelated unit treated as nested automount", err)
	}
}

func TestCollisionEffectivePropertiesAndExternalChanges(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*CollisionChecker, *Generation, *SystemdView, Ownership)
	}{
		{"alternate fragment", func(_ *CollisionChecker, _ *Generation, v *SystemdView, _ Ownership) {
			v.Units[0].FragmentPath = "/run/systemd/generator/srv-team.automount"
		}},
		{"effective dropin", func(_ *CollisionChecker, _ *Generation, v *SystemdView, _ Ownership) {
			v.Units[0].DropInPaths = []string{"/elsewhere/custom.conf"}
		}},
		{"masked", func(_ *CollisionChecker, _ *Generation, v *SystemdView, _ Ownership) { v.Units[0].LoadState = "masked" }},
		{"bad-setting", func(_ *CollisionChecker, _ *Generation, v *SystemdView, _ Ownership) {
			v.Units[0].LoadState = "bad-setting"
		}},
		{"external bytes", func(c *CollisionChecker, g *Generation, _ *SystemdView, _ Ownership) {
			if err := os.WriteFile(filepath.Join(c.UnitDirectory, g.Files[0].Name), []byte("external edit"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing effective fragment", func(c *CollisionChecker, g *Generation, _ *SystemdView, _ Ownership) {
			if err := os.Remove(filepath.Join(c.UnitDirectory, g.Files[0].Name)); err != nil {
				t.Fatal(err)
			}
		}},
		{"hard link", func(c *CollisionChecker, g *Generation, _ *SystemdView, _ Ownership) {
			if err := os.Link(filepath.Join(c.UnitDirectory, g.Files[0].Name), filepath.Join(c.UnitDirectory, "alias")); err != nil {
				t.Fatal(err)
			}
		}},
		{"permissions", func(c *CollisionChecker, g *Generation, _ *SystemdView, _ Ownership) {
			root := openAutomountFixture(t, c.UnitDirectory)
			if err := root.Chmod(g.Files[0].Name, 0o664); err != nil {
				t.Fatal(err)
			}
		}},
		{"changed link", func(c *CollisionChecker, g *Generation, _ *SystemdView, _ Ownership) {
			p := filepath.Join(c.UnitDirectory, WantsDirectory, filepath.Base(g.Links[0].Path))
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/other/"+filepath.Base(p), p); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, g, view, owned := collisionFixture(t)
			installOwned(t, c, g, view, owned)
			test.edit(c, g, view, owned)
			if err := c.Check(t.Context(), g, owned); !errors.Is(err, ErrConflict) {
				t.Fatal("effective conflict or external modification missed", err)
			}
		})
	}
}

func TestCollisionFailClosedBoundariesAndCancellation(t *testing.T) {
	c, g, view, owned := collisionFixture(t)
	original := c.Systemd
	sentinel := errors.New("private systemd failure")
	c.Systemd = SystemdReadFunc(func(context.Context) (*SystemdView, error) { return nil, sentinel })
	err := c.Check(t.Context(), g, owned)
	if err == nil || !errors.Is(err, sentinel) || strings.Contains(err.Error(), sentinel.Error()) {
		t.Fatal("manager failure lost or untrusted diagnostic exposed", err)
	}
	for _, v := range []*SystemdView{
		nil,
		{},
		{UnitPaths: make([]string, MaxUnitPaths+1)},
		{UnitPaths: []string{"/tmp"}, Units: make([]SystemdUnit, MaxInspectionUnits+1)},
		{UnitPaths: []string{"relative"}},
		{UnitPaths: []string{c.UnitDirectory}, Units: []SystemdUnit{{Name: "srv-team.mount", Where: "/wrong", LoadState: "loaded"}}},
		{UnitPaths: []string{c.UnitDirectory}, Units: []SystemdUnit{{Name: "srv-team.mount", LoadState: "invalid"}}},
		{UnitPaths: []string{c.UnitDirectory}, Units: []SystemdUnit{{Name: "srv-team.mount", LoadState: "loaded", FragmentPath: c.UnitDirectory + "/srv-team.mount"}}},
	} {
		c.Systemd = SystemdReadFunc(func(context.Context) (*SystemdView, error) { return v, nil })
		if err := c.Check(t.Context(), g, owned); err == nil {
			t.Fatal("incomplete/invalid manager boundary accepted")
		}
	}
	c.Systemd = original
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.Check(ctx, g, owned); !errors.Is(err, context.Canceled) {
		t.Fatal("inspection cancellation ignored", err)
	}
	view.UnitPaths = append(view.UnitPaths, c.UnitDirectory+"/missing")
	if err := c.Check(t.Context(), g, owned); err != nil {
		t.Fatal("optional missing load path rejected", err)
	}
	before := slices.Clone(g.Files)
	g.Files = slices.Clone(g.Files)
	g.Files[0].Path = "/elsewhere/unowned.mount"
	if err := c.Check(t.Context(), g, owned); err == nil {
		t.Fatal("tampered generation accepted")
	}
	g.Files = before
	badOwned := Ownership{Files: map[string][32]byte{"/elsewhere/srv-team.mount": g.Files[0].Hash}}
	if err := c.Check(t.Context(), g, badOwned); err == nil {
		t.Fatal("ownership outside publication directory accepted")
	}
	badOwned = Ownership{Files: map[string][32]byte{c.UnitDirectory + "/./srv-team.mount": g.Files[0].Hash}}
	if err := c.Check(t.Context(), g, badOwned); err == nil {
		t.Fatal("noncanonical private ownership key accepted")
	}
	owned.Links["/elsewhere/srv-team.automount"] = "../srv-team.automount"
	if err := c.Check(t.Context(), g, owned); err == nil {
		t.Fatal("invalid link ownership claim accepted")
	}
}

func TestCollisionNoFollowDirectoriesAndUnitFiles(t *testing.T) {
	for _, name := range []string{"load-path", "dropin", "wants", "owned-file"} {
		t.Run(name, func(t *testing.T) {
			c, g, view, owned := collisionFixture(t)
			other := t.TempDir()
			switch name {
			case "load-path":
				p := filepath.Join(c.UnitDirectory, "alias")
				if err := os.Symlink(other, p); err != nil {
					t.Fatal(err)
				}
				view.UnitPaths = append(view.UnitPaths, p)
			case "dropin":
				if err := os.Symlink(other, filepath.Join(c.UnitDirectory, "srv-team.mount.d")); err != nil {
					t.Fatal(err)
				}
			case "wants":
				if err := os.Symlink(other, filepath.Join(c.UnitDirectory, WantsDirectory)); err != nil {
					t.Fatal(err)
				}
			case "owned-file":
				target := filepath.Join(other, "private-data")
				if err := os.WriteFile(target, g.Files[0].Data, 0o600); err != nil {
					t.Fatal(err)
				}
				p := filepath.Join(c.UnitDirectory, g.Files[0].Name)
				if err := os.Symlink(target, p); err != nil {
					t.Fatal(err)
				}
				owned.Files[p] = g.Files[0].Hash
			}
			if err := c.Check(t.Context(), g, owned); err == nil {
				t.Fatal("symlink followed during collision inspection")
			}
			after, err := os.ReadDir(other)
			if err != nil || name != "owned-file" && len(after) != 0 {
				t.Fatal("inspection modified symlink destination", err)
			}
		})
	}
}

func TestCollisionDecoderAndInventoryLimits(t *testing.T) {
	if !overlapsTargets("/srv/team", []string{"/srv/team-other", "/srv/team/child"}) ||
		overlapsTargets("/srv/team", []string{"/srv/team-other", "/srv/teammate"}) {
		t.Fatal("prefix-adjacent sibling concealed a descendant automount")
	}
	for _, target := range []string{"/", "/srv/a-b", "/srv/a b", "/.hidden/path", `/srv/back\slash`, "/srv/数据", "/srv/100%"} {
		if target == "/" {
			got, _, ok := unitTarget("-.mount")
			if !ok || got != target {
				t.Fatal("root filesystem inventory failed")
			}
			continue
		}
		mount, automount, err := unitNames(target)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{mount, automount} {
			got, _, ok := unitTarget(name)
			if !ok || got != target {
				t.Fatal("byte-exact decoder disagreement", target, got, ok)
			}
		}
	}
	for _, name := range []string{"", ".mount", "foo.service", "foo@.mount", `foo\xFF.mount`, `foo\xxg.mount`, "foo--bar.mount", `foo\x2Fbar.mount`, ".foo.mount"} {
		if _, _, ok := unitTarget(name); ok {
			t.Fatal("invalid/alias unit inventory name accepted", name)
		}
	}
	if !reflect.DeepEqual(dropInDirectories("srv-team.mount"), []string{"mount.d", "srv-team.mount.d", "srv-.mount.d"}) {
		t.Fatal("prefix/type-wide dropin coverage differs")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := inspectionDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAutomountFixture(t, f)
	count := MaxInspectionEntries
	if err := inspectDropIns(t.Context(), f, &count); !errors.Is(err, ErrLimit) {
		t.Fatal("exact inventory resource threshold not enforced", err)
	}
}
