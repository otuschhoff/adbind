//go:build linux

package automount

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func renderedFixture(t *testing.T, schema, key, information string) (*Compiler, *Compilation, *Generation) {
	t.Helper()
	c, root, entries := compilerFixture(t, schema, func(context.Context, string) error { return nil })
	p, _ := profile(schema)
	set(entries[3], p.key, key)
	set(entries[3], p.information, information)
	if strings.HasPrefix(key, "/") {
		set(entries[2], p.key, "/-")
	}
	compiled, err := compileFixture(t, c, root, entries)
	if err != nil {
		t.Fatal(err)
	}
	g, err := c.Render(t.Context(), compiled)
	if err != nil {
		t.Fatal(err)
	}
	return c, compiled, g
}

func TestRendererFullGoldenAndStableHashes(t *testing.T) {
	mount := "# Managed by adbind automount sync. Do not edit.\n[Unit]\nDescription=AD-managed filesystem\n\n[Mount]\nWhat=files.example.com:/exports/team\nWhere=/srv/team\nType=nfs4\nOptions=rw,hard\nTimeoutSec=90s\nDirectoryMode=0755\n"
	automount := "# Managed by adbind automount sync. Do not edit.\n[Unit]\nDescription=AD-managed automount\n\n[Automount]\nWhere=/srv/team\nTimeoutIdleSec=300s\nDirectoryMode=0755\n\n[Install]\nWantedBy=multi-user.target\n"
	var hash [32]byte
	for _, schema := range []string{"rfc2307bis", "sun", "nis"} {
		t.Run(schema, func(t *testing.T) {
			c, root, entries := compilerFixture(t, schema, nil)
			p, _ := profile(schema)
			set(entries[3], p.key, "team")
			set(entries[3], p.information, "-fstype=nfs4,rw,hard files.example.com:/exports/team")
			compiled, err := compileFixture(t, c, root, entries)
			if err != nil {
				t.Fatal(err)
			}
			g, err := c.Render(t.Context(), compiled)
			if err != nil {
				t.Fatal(err)
			}
			wantFiles := []UnitFile{
				{"srv-team.automount", UnitDirectory + "/srv-team.automount", []byte(automount), 0o644, sha256.Sum256([]byte(automount))},
				{"srv-team.mount", UnitDirectory + "/srv-team.mount", []byte(mount), 0o644, sha256.Sum256([]byte(mount))},
			}
			wantLinks := []BootLink{{UnitDirectory + "/" + WantsDirectory + "/srv-team.automount", "../srv-team.automount"}}
			if !reflect.DeepEqual(g.Files, wantFiles) || !reflect.DeepEqual(g.Links, wantLinks) || len(g.Metadata) != 1 ||
				g.Metadata[0].Source != compiled.Mounts[0].Source || g.Metadata[0].MasterSource != compiled.Mounts[0].MasterSource {
				t.Fatalf("unit/link/private metadata golden mismatch: %+v", g)
			}
			if hash != ([32]byte{}) && hash != g.Hash {
				t.Fatal("schema changed rendered hash")
			}
			hash = g.Hash
			slices.Reverse(entries)
			reordered, err := compileFixture(t, c, root, entries)
			if err != nil {
				t.Fatal(err)
			}
			again, err := c.Render(t.Context(), reordered)
			if err != nil || !reflect.DeepEqual(g, again) {
				t.Fatal("LDAP ordering changed generation", err)
			}
			for _, f := range g.Files {
				if strings.Contains(string(f.Data), fixtureBase) || strings.Contains(string(f.Data), "network-online") ||
					strings.Contains(string(f.Data), "adbind.service") || f.Mode != 0o644 {
					t.Fatal("private metadata or lifecycle dependency leaked into units")
				}
			}
		})
	}
}

func TestRendererOptionsAndFractionalTimeouts(t *testing.T) {
	c, root, entries := compilerFixture(t, "sun", nil)
	idle, timeout := c.policy.IdleTimeout, c.policy.MountTimeout
	c.policy.IdleTimeout, c.policy.MountTimeout = time.Second+234*time.Microsecond, time.Second+567*time.Microsecond
	set(entries[2], "automountInformation", "auto.data -ro,rw,vers=3")
	set(entries[3], "automountInformation", "-vers=4,rw,ro host:/export")
	compiled, err := compileFixture(t, c, root, entries)
	if err != nil {
		t.Fatal(err)
	}
	g, err := c.Render(t.Context(), compiled)
	if err != nil || !strings.Contains(string(g.Files[1].Data), "Options=ro,rw,vers=3,vers=4,rw,ro\n") ||
		!strings.Contains(string(g.Files[1].Data), "TimeoutSec=1000567us\n") || !strings.Contains(string(g.Files[0].Data), "TimeoutIdleSec=1000234us\n") {
		t.Fatal("option order or microsecond precision lost", g, err)
	}
	c.policy.IdleTimeout, c.policy.MountTimeout = idle, timeout
	_, _, local := renderedFixture(t, "sun", "/mnt/local", `-fstype=ext4,context="system_u:object_r:tmp_t:s0:c127,c456",rw :/dev/archive`)
	if !strings.Contains(string(local.Files[1].Data), `Options=context="system_u:object_r:tmp_t:s0:c127,c456",rw`) {
		t.Fatal("native SELinux comma quoting lost")
	}
	for _, value := range []time.Duration{0, time.Second, time.Hour, 1234 * time.Microsecond} {
		if _, err := unitDuration(value); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []time.Duration{-1, time.Second + time.Nanosecond} {
		if _, err := unitDuration(value); !errors.Is(err, ErrRepresentation) {
			t.Fatal("unrepresentable duration accepted")
		}
	}
}

func TestRendererRejectsUnrepresentableValuesAndTampering(t *testing.T) {
	for _, test := range []struct{ key, info string }{
		{"trailing ", "host:/export"},
		{`trailing\`, "host:/export"},
		{"source-space", `"host:/trailing "`},
		{"source-slash", `host:/trailing\\`},
		{"cifs-comma", `-fstype=cifs,username="alice,guest" ://host/share`},
		{"credentials-comma", `-fstype=cifs,credentials="/etc/adbind/mount-credentials/a,b" ://host/share`},
		{"options-comma", `-vers="4,rw" host:/export`},
		{"options-quote", `-vers="4\"rw" host:/export`},
		{"options-slash", `-vers=4\\rw host:/export`},
		{strings.Repeat("a", 243), "host:/export"},
		{"long-source", "host:/" + strings.Repeat("a", 4090)},
	} {
		t.Run(test.key, func(t *testing.T) {
			c, root, entries := compilerFixture(t, "sun", func(context.Context, string) error { return nil })
			set(entries[3], "cn", test.key)
			set(entries[3], "automountInformation", test.info)
			compiled, err := compileFixture(t, c, root, entries)
			if err != nil {
				t.Fatal("fixture must compile before representability rejection", err)
			}
			g, err := c.Render(t.Context(), compiled)
			if g != nil || !errors.Is(err, ErrRepresentation) {
				t.Fatal("unrepresentable input was not rejected atomically", g, err)
			}
		})
	}
	c, compiled, g := renderedFixture(t, "sun", "team", "host:/export")
	for _, mutate := range []func(*Compilation){
		func(x *Compilation) { x.Mounts[0].What = "host:/changed" },
		func(x *Compilation) { x.Mounts[0].Type = "cifs" },
		func(x *Compilation) { x.Mounts[0].Source.Key = "changed" },
		func(x *Compilation) { x.Hash[0] ^= 1 },
		func(x *Compilation) { x.SnapshotHash[0] ^= 1 },
		func(x *Compilation) { x.Unreferenced = []string{"fabricated"} },
	} {
		tampered := *compiled
		tampered.Mounts = slices.Clone(compiled.Mounts)
		mutate(&tampered)
		if out, err := c.Render(t.Context(), &tampered); out != nil || err == nil {
			t.Fatal("mutated compiler output accepted")
		}
	}
	fabricated := &Compilation{Mounts: compiled.Mounts, Hash: compiled.Hash}
	if out, err := c.Render(t.Context(), fabricated); out != nil || err == nil {
		t.Fatal("fabricated compiler output accepted")
	}
	foreign, _, _ := compilerFixture(t, "sun", nil)
	if out, err := foreign.Render(t.Context(), compiled); out != nil || err == nil {
		t.Fatal("foreign frozen policy accepted")
	}
	tampered := *g
	tampered.Files = slices.Clone(g.Files)
	tampered.Files[0].Data = []byte("modified")
	if validateGeneration(t.Context(), &tampered) == nil {
		t.Fatal("modified rendered bytes accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := c.Render(ctx, compiled); out != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("render cancellation ignored")
	}
	if _, _, err := unitNames("/srv/" + strings.Repeat("a", 241)); err != nil {
		t.Fatal("exact 255-byte automount name rejected", err)
	}
	if _, _, err := unitNames("/srv/" + strings.Repeat("a", 242)); err == nil {
		t.Fatal("overlength automount name accepted")
	}
	for _, target := range []string{"/", "/srv//key", "/srv/key/", "/srv/../key", "srv/key"} {
		if _, _, err := unitNames(target); err == nil {
			t.Fatal("noncanonical target accepted")
		}
	}
}

func TestRendererNativeSystemdTools(t *testing.T) {
	const escape, analyze = "/usr/bin/systemd-escape", "/usr/bin/systemd-analyze"
	for _, tool := range []string{escape, analyze} {
		if _, err := os.Stat(tool); err != nil {
			t.Skipf("%s is unavailable: %v", tool, err)
		}
	}
	dir := t.TempDir()
	for _, name := range []string{"default.target", "basic.target", "sysinit.target", "local-fs.target", "remote-fs.target", "umount.target", "network.target", "network-online.target", "multi-user.target", "shutdown.target"} {
		if writeFileErr := os.WriteFile(filepath.Join(dir, name), []byte("[Unit]\nDescription=Isolated verification target\n"), 0o600); writeFileErr != nil {
			t.Fatal(writeFileErr)
		}
	}
	// Give the native oracle independent, fixed inputs, never renderer output.
	const a80 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const longKey = a80 + a80 + a80 + "a"
	mounts, err := exec.CommandContext(t.Context(), escape, "--path", "--suffix=mount", "--",
		"/srv/ordinary", "/srv/.hidden", "/srv/dash-key", "/srv/space key", `/srv/back\slash`,
		"/srv/100%literal", "/srv/café", "/srv/数据", `/srv/quoted'"key`, "/srv/"+longKey, "/.hidden/Key-0000").Output()
	if err != nil {
		t.Fatal(err)
	}
	automounts, err := exec.CommandContext(t.Context(), escape, "--path", "--suffix=automount", "--",
		"/srv/ordinary", "/srv/.hidden", "/srv/dash-key", "/srv/space key", `/srv/back\slash`,
		"/srv/100%literal", "/srv/café", "/srv/数据", `/srv/quoted'"key`, "/srv/"+longKey).Output()
	if err != nil {
		t.Fatal(err)
	}
	nativeMounts, nativeAutomounts := strings.Fields(string(mounts)), strings.Fields(string(automounts))
	keys := []string{"ordinary", ".hidden", "dash-key", "space key", `back\slash`, "100%literal", "café", "数据", `quoted'"key`, longKey}
	if len(nativeMounts) != len(keys)+1 || len(nativeAutomounts) != len(keys) {
		t.Fatal("unexpected systemd-escape result count")
	}
	var files []string
	stage := func(file UnitFile) {
		t.Helper()
		if !filepath.IsLocal(file.Name) || filepath.Base(file.Name) != file.Name {
			t.Fatalf("not a unit basename: %q", file.Name)
		}
		if writeErr := os.WriteFile(filepath.Join(dir, file.Name), file.Data, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		files = append(files, file.Name)
	}
	for i, key := range keys {
		_, _, g := renderedFixture(t, "sun", key, `"host:/export/&"`)
		if g.Metadata[0].Where != "/srv/"+key || g.Metadata[0].MountUnit != nativeMounts[i] || g.Metadata[0].AutomountUnit != nativeAutomounts[i] {
			t.Fatalf("systemd-escape disagreement for %q: %+v", key, g.Metadata[0])
		}
		for _, file := range g.Files {
			if file.Name != nativeMounts[i] && file.Name != nativeAutomounts[i] {
				t.Fatalf("unexpected generated unit name %q", file.Name)
			}
			stage(file)
		}
		target, kind, valid := unitTarget(g.Metadata[0].AutomountUnit)
		if !valid || kind != ".automount" || target != g.Metadata[0].Where {
			t.Fatal("UTF-8-safe inventory path decoder failed", target, valid)
		}
	}
	_, _, direct := renderedFixture(t, "sun", "/mnt/archive", "-fstype=ext4,ro :/dev/disk/by-label/archive")
	_, _, bind := renderedFixture(t, "sun", "bind", `-fstype=none,bind :/srv/source`)
	_, _, cifs := renderedFixture(t, "sun", "cifs", "-fstype=cifs,rw ://host/share")
	_, _, maxSource := renderedFixture(t, "sun", "max-source", "host:/"+strings.Repeat("a", 4089))
	c, root, entries := compilerFixture(t, "sun", nil)
	c.policy.AllowedMountRoots = []string{"/.hidden"}
	set(entries[2], "cn", "/.hidden")
	compiled, err := compileFixture(t, c, root, entries)
	if err != nil {
		t.Fatal(err)
	}
	hidden, err := c.Render(t.Context(), compiled)
	if err != nil {
		t.Fatal(err)
	}
	if hidden.Metadata[0].Where != "/.hidden/Key-0000" || nativeMounts[len(keys)] != hidden.Metadata[0].MountUnit || !strings.HasPrefix(hidden.Metadata[0].MountUnit, `\x2e`) {
		t.Fatal("leading root dot escaping disagrees with systemd", hidden.Metadata[0].Where, nativeMounts[len(keys)])
	}
	for _, g := range []*Generation{direct, bind, cifs, hidden, maxSource} {
		for _, file := range g.Files {
			stage(file)
		}
	}
	const target = "fixture.target"
	required := filepath.Join(dir, target+".requires")
	if mkdirErr := os.Mkdir(required, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	if writeErr := os.WriteFile(filepath.Join(dir, target), []byte("[Unit]\nDescription=Rendered fixture units\n"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	for _, name := range files {
		if linkErr := os.Symlink("../"+name, filepath.Join(required, name)); linkErr != nil {
			t.Fatal(linkErr)
		}
	}
	verify := func() ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), analyze, "verify", "--generators=no", "--man=no", "--recursive-errors=yes", "./"+target)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "SYSTEMD_UNIT_PATH="+dir, "SYSTEMD_COLORS=0")
		return cmd.CombinedOutput()
	}
	out, err := verify()
	if err != nil || len(out) != 0 {
		t.Fatalf("isolated native verification failed (no manager or mounts are invoked):\n%s\n%v", out, err)
	}
	if err := os.WriteFile(filepath.Join(dir, nativeMounts[0]), []byte("[Mount]\nWhere=/not-the-unit-name\nWhat=/dev/null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := verify(); err == nil || !strings.Contains(string(out), nativeMounts[0]) {
		t.Fatalf("native verifier failed to reject a broken dependency: %v\n%s", err, out)
	}
}
