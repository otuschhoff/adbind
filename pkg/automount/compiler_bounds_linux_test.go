//go:build linux

package automount

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestCompilerExactMountPairAndIntermediateBudgets(t *testing.T) {
	c, root, _ := compilerFixture(t, "rfc2307bis", nil)
	for _, count := range []int{5000, 5001} {
		_, entries := hierarchy("rfc2307bis", fixtureBase, count)
		entries = append(entries, object("CN=Second,CN=Master,"+fixtureBase, []string{"automount"}, map[string][]string{"automountKey": {"/mnt"}, "automountInformation": {"auto.data"}}))
		result, err := compileFixture(t, c, root, entries)
		if count == 5000 {
			if err != nil || len(result.Mounts) != MaxMountPairs {
				t.Fatal("exact mount-pair limit rejected", err)
			}
		} else if result != nil || !errors.Is(err, ErrLimit) {
			t.Fatal("mount-pair overflow accepted", err)
		}
	}
	for _, stage := range []string{"parser", "expansion"} {
		count, sourceSize := 400, 30000
		if stage == "expansion" {
			count, sourceSize = 2000, 4000
		}
		_, entries := hierarchy("rfc2307bis", fixtureBase, count)
		value := "host:/" + strings.Repeat("x", sourceSize) + "/&"
		for _, entry := range entries[3:] {
			set(entry, "automountInformation", value)
		}
		if stage == "expansion" {
			set(entries[2], "automountKey", "/srv/base-0")
			for i := 1; i < 5; i++ {
				entries = append(entries, object(fmt.Sprintf("CN=Ref-%d,CN=Master,%s", i, fixtureBase), []string{"automount"},
					map[string][]string{"automountKey": {fmt.Sprintf("/srv/base-%d", i)}, "automountInformation": {"auto.data"}}))
			}
		}
		snapshot, err := decodeSnapshot(c.policy, root, entries)
		if err != nil {
			t.Fatal("input was already over LDAP limits rather than compiler stage limits", stage, err)
		}
		if result, err := c.Compile(t.Context(), snapshot); result != nil || !errors.Is(err, ErrLimit) {
			t.Fatal("compiler intermediate budget not enforced", stage, err)
		}
	}
	record, err := ParseMount("CN=bounded", strings.Repeat("&", MaxValueBytes))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := substitute(record.DN, record.Location, strings.Repeat("k", 4096)); !errors.Is(err, ErrLimit) {
		t.Fatal("substitution expansion unbounded", err)
	}
}

func TestCompilerFreezesPolicyAndProtectsConfiguredResources(t *testing.T) {
	cfg := readerConfig(t, "")
	cfg.AutomountSync.AllowedMountRoots = []string{"/srv"}
	cfg.Kerberos.Keytab = "/srv/private/keytab"
	c, err := NewCompiler(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AutomountSync.AllowedMountRoots[0] = "/changed"
	cfg.Kerberos.Keytab = "/elsewhere/keytab"
	root, entries := hierarchy("rfc2307bis", fixtureBase, 1)
	if _, err := compileFixture(t, c, root, entries); err != nil {
		t.Fatal("configuration mutation changed frozen compiler", err)
	}
	set(entries[2], "automountKey", "/-")
	set(entries[3], "automountKey", "/srv/private")
	if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrPolicy) {
		t.Fatal("target covered original configured keytab", err)
	}
}

func TestCompilerEmptyMapsValidateMasterBasesAndPreserveUnusedReports(t *testing.T) {
	for _, base := range []string{"/outside", "/srv/../mnt", "/etc/adbind/maps"} {
		c, root, entries := compilerFixture(t, "rfc2307bis", nil)
		c.policy.AllowedMountRoots = append(c.policy.AllowedMountRoots, "/etc")
		set(entries[2], "automountKey", base)
		if result, err := compileFixture(t, c, root, entries[:3]); result != nil || !errors.Is(err, ErrPolicy) {
			t.Fatal("empty map bypassed base path policy", base, err)
		}
	}
	c, root, entries := compilerFixture(t, "rfc2307bis", nil)
	// An empty master validates the unused map but emits no mount.
	entries = slices.Delete(entries, 2, 3)
	result, err := compileFixture(t, c, root, entries)
	if err != nil || len(result.Mounts) != 0 || len(result.Unreferenced) != 1 || result.Unreferenced[0] != "auto.data" {
		t.Fatal(result, err)
	}
	oldHash, oldSnapshot := result.Hash, result.SnapshotHash
	set(entries[2], "automountInformation", "host:/changed-unused")
	result, err = compileFixture(t, c, root, entries)
	if err != nil || result.Hash != oldHash || result.SnapshotHash == oldSnapshot {
		t.Fatal("unused data changed unit generation hash or lost snapshot identity", err)
	}
}

func TestCompilerLiteralMetacharactersAndUTF8Keys(t *testing.T) {
	c, root, entries := compilerFixture(t, "sun", nil)
	set(entries[3], "cn", "café %name")
	set(entries[3], "automountInformation", `"host:/percent%/\$literal/\&/&"`)
	result, err := compileFixture(t, c, root, entries)
	if err != nil || result.Mounts[0].Where != "/srv/café %name" || result.Mounts[0].What != "host:/percent%/$literal/&/café %name" {
		t.Fatal("literal or UTF-8 values were normalized or expanded incorrectly", result, err)
	}
	set(entries[3], "automountInformation", "rhost:=host;type:=nfs;fs:=/export")
	if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatal("AMD grammar not recognized", err)
	}
	set(entries[3], "automountInformation", "-fstype=none,bind :/")
	if result, err := compileFixture(t, c, root, entries); err != nil || result.Mounts[0].What != "/" {
		t.Fatal("single bind of local root mistaken for a root target or recursive bind", err)
	}
}

func TestCompilerCredentialCancellationRetainsNoPartialState(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, root, entries := compilerFixture(t, "rfc2307bis", func(context.Context, string) error { cancel(); return context.Canceled })
	set(entries[3], "automountInformation", "-fstype=cifs,credentials=/etc/adbind/mount-credentials/test ://server/share")
	snapshot, err := decodeSnapshot(c.policy, root, entries)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := c.Compile(ctx, snapshot); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("metadata cancellation lost classification or returned desired state", err)
	}
}
