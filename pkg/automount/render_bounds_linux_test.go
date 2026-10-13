//go:build linux

package automount

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestRendererExactPairLimitAndEmptyGeneration(t *testing.T) {
	c, root, _ := compilerFixture(t, "rfc2307bis", nil)
	_, entries := hierarchy("rfc2307bis", fixtureBase, 5000)
	entries = append(entries, object("CN=Second,CN=Master,"+fixtureBase, []string{"automount"}, map[string][]string{"automountKey": {"/mnt"}, "automountInformation": {"auto.data"}}))
	compiled, err := compileFixture(t, c, root, entries)
	if err != nil {
		t.Fatal(err)
	}
	g, err := c.Render(t.Context(), compiled)
	if err != nil || len(g.Files) != 2*MaxMountPairs || len(g.Links) != MaxMountPairs || len(g.Metadata) != MaxMountPairs {
		t.Fatal("exact 10000-pair output shape rejected", err)
	}
	for i := range g.Files {
		if i > 0 && g.Files[i-1].Name >= g.Files[i].Name {
			t.Fatal("file intents are not sorted and unique")
		}
	}
	c, root, entries = compilerFixture(t, "sun", nil)
	entries = slices.Delete(entries, 2, 3)
	compiled, err = compileFixture(t, c, root, entries)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := c.Render(t.Context(), compiled)
	if err != nil || len(empty.Files)+len(empty.Links)+len(empty.Metadata) != 0 || empty.Hash == ([32]byte{}) {
		t.Fatal("valid empty master was not represented deterministically", err)
	}
	set(entries[2], "automountInformation", "host:/changed-unused")
	compiled, err = compileFixture(t, c, root, entries)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := c.Render(t.Context(), compiled)
	if err != nil || changed.Hash != empty.Hash || changed.SnapshotHash == empty.SnapshotHash {
		t.Fatal("unreferenced edits changed unit intent or lost source freshness", err)
	}
}

func TestRendererPrivateBudgetsCredentialsAndSpecifiers(t *testing.T) {
	count := 0
	c, root, entries := compilerFixture(t, "sun", func(context.Context, string) error { count++; return nil })
	set(entries[3], "automountInformation", "-fstype=cifs,credentials=/etc/adbind/mount-credentials/host ://host/share")
	compiled, err := compileFixture(t, c, root, entries)
	if err != nil || count != 1 {
		t.Fatal("compiler credential fixture failed", err)
	}
	if _, err := c.Render(t.Context(), compiled); err != nil || count != 1 {
		t.Fatal("pure renderer reopened credentials", err)
	}
	_, _, g := renderedFixture(t, "sun", "100%literal", `-vers=4,custom="a b%name" "host:/export/\$literal/&"`)
	if !strings.Contains(string(g.Files[1].Data), "Options=vers=4,custom=a b%%name\n") ||
		!strings.Contains(string(g.Files[1].Data), "What=host:/export/$literal/100%%literal\n") ||
		!strings.Contains(string(g.Files[0].Data), "Where=/srv/100%%literal\n") {
		t.Fatal("literal whitespace, escaped expansion or systemd specifiers were not preserved")
	}
	copied := *compiled
	copied.Mounts = slices.Clone(compiled.Mounts)
	copied.Mounts[0].Source.MapDN = strings.Repeat("x", MaxSnapshotBytes+1)
	if _, err := compilationSeal(t.Context(), &copied); !errors.Is(err, ErrLimit) {
		t.Fatal("private provenance hash budget not enforced", err)
	}
	big := *g
	big.Files = slices.Clone(g.Files)
	big.Files[0].Data = make([]byte, MaxUnitBytes+1)
	if err := validateGeneration(t.Context(), &big); !errors.Is(err, ErrLimit) {
		t.Fatal("per-unit data budget not enforced", err)
	}
}

func FuzzUnitRendering(f *testing.F) {
	for _, info := range []string{`host:/export/&`, `-fstype=none,bind :/source`, `-fstype=ext4,context="a,b" :/dev/archive`, `-fstype=cifs,username="alice,pass=hidden" ://host/share`, `"host:/a b/100%"`} {
		f.Add(info)
	}
	f.Fuzz(func(t *testing.T, info string) {
		if len(info) > MaxValueBytes {
			return
		}
		c, root, entries := compilerFixture(t, "sun", func(context.Context, string) error { return nil })
		set(entries[3], "automountInformation", info)
		compiled, err := compileFixture(t, c, root, entries)
		if err != nil {
			return
		}
		g, err := c.Render(t.Context(), compiled)
		if err != nil {
			if g != nil || !errors.Is(err, ErrRepresentation) && !errors.Is(err, ErrLimit) {
				t.Fatal("unexpected/partial rendering failure", err)
			}
			return
		}
		if len(g.Files) != 2 || len(g.Links) != 1 || len(g.Metadata) != 1 || validateGeneration(t.Context(), g) != nil {
			t.Fatal("invalid rendered output shape")
		}
		for _, file := range g.Files {
			if !strings.HasSuffix(string(file.Data), "\n") || strings.Count(string(file.Data), "\n[") != map[bool]int{true: 3, false: 2}[strings.HasSuffix(file.Name, ".automount")] {
				t.Fatal("section injection or incomplete unit")
			}
		}
	})
}
