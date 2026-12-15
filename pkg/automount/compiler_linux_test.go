//go:build linux

package automount

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/ldap/v3"
)

func compilerFixture(t *testing.T, schema string, verifier CredentialsVerifier) (*Compiler, *ldap.Entry, []*ldap.Entry) {
	t.Helper()
	cfg := readerConfig(t, "")
	cfg.AutomountSync.Schema = schema
	cfg.AutomountSync.AllowedMountRoots = []string{"/srv", "/mnt", "/home", "/var/tmp"}
	cfg.AutomountSync.AllowedFSTypes = []string{"nfs", "nfs4", "cifs", "ext4", "xfs", "btrfs", "iso9660", "none"}
	c, err := NewCompiler(cfg, verifier)
	if err != nil {
		t.Fatal(err)
	}
	root, entries := hierarchy(schema, fixtureBase, 1)
	return c, root, entries
}

func compileFixture(t *testing.T, c *Compiler, root *ldap.Entry, entries []*ldap.Entry) (*Compilation, error) {
	t.Helper()
	snapshot, err := decodeSnapshot(c.policy, root, entries)
	if err != nil {
		return nil, err
	}
	return c.Compile(t.Context(), snapshot)
}

func TestCompilerFullGoldenAcrossSchemaProfiles(t *testing.T) {
	dataDN, masterDN, directDN := "CN=Data,"+fixtureBase, "CN=Master,"+fixtureBase, "CN=Direct,"+fixtureBase
	golden := []Mount{
		{
			Where: "/mnt/archive", What: "/dev/disk/by-label/archive", Type: "ext4", Options: []Option{{"ro", "", false}},
			IdleTimeout: 5 * time.Minute, MountTimeout: 90 * time.Second,
			Source: Provenance{directDN, "CN=Archive," + directDN, "/mnt/archive"}, MasterSource: Provenance{masterDN, "CN=DirectReference," + masterDN, "/-"},
		},
		{
			Where: "/srv/share", What: "//server/share", Type: "cifs", Options: []Option{{"rw", "", false}, {"nosuid", "", false}, {"ro", "", false}},
			IdleTimeout: 30 * time.Second, MountTimeout: 90 * time.Second,
			Source: Provenance{dataDN, "CN=Share," + dataDN, "share"}, MasterSource: Provenance{masterDN, "CN=Reference," + masterDN, "/srv"},
		},
		{
			Where: "/srv/team", What: "[2001:db8::1]:/exports/team/&", Type: "nfs4", Options: []Option{{"rw", "", false}, {"nosuid", "", false}, {"ro", "", false}, {"hard", "", false}},
			IdleTimeout: 30 * time.Second, MountTimeout: 90 * time.Second,
			Source: Provenance{dataDN, "CN=Record-0000," + dataDN, "team"}, MasterSource: Provenance{masterDN, "CN=Reference," + masterDN, "/srv"},
		},
	}
	var hash [32]byte
	for _, schema := range []string{"rfc2307bis", "sun", "nis"} {
		t.Run(schema, func(t *testing.T) {
			c, root, entries := compilerFixture(t, schema, nil)
			p, _ := profile(schema)
			set(entries[2], p.information, "auto.data rw,nosuid --timeout=30")
			set(entries[3], p.key, "team")
			set(entries[3], p.information, `-fstype=nfs4,ro,hard [2001:db8::1]:/exports/&/\&`)
			entries = append(entries,
				object("CN=Share,"+dataDN, []string{p.entryClass}, map[string][]string{p.key: {"share"}, p.information: {"-fstype=cifs,ro ://server/share"}, "nisMapName": {"auto.data"}}),
				object(directDN, []string{p.mapClass}, map[string][]string{p.mapName: {"auto.direct"}}),
				object("CN=DirectReference,"+masterDN, []string{p.entryClass}, map[string][]string{p.key: {"/-"}, p.information: {"auto.direct"}, "nisMapName": {"auto.master"}}),
				object("CN=Archive,"+directDN, []string{p.entryClass}, map[string][]string{p.key: {"/mnt/archive"}, p.information: {"-fstype=ext4,ro :/dev/disk/by-label/archive"}, "nisMapName": {"auto.direct"}}),
				object("CN=Unused,"+fixtureBase, []string{p.mapClass}, map[string][]string{p.mapName: {"auto.unused"}}),
				object("CN=UnusedKey,CN=Unused,"+fixtureBase, []string{p.entryClass}, map[string][]string{p.key: {"unused"}, p.information: {"host:/unused"}, "nisMapName": {"auto.unused"}}))
			result, err := compileFixture(t, c, root, entries)
			if err != nil || !reflect.DeepEqual(result.Mounts, golden) || !reflect.DeepEqual(result.Unreferenced, []string{"auto.unused"}) || result.SnapshotHash == ([32]byte{}) {
				t.Fatalf("full semantic golden mismatch: %+v, %v", result, err)
			}
			if hash != ([32]byte{}) && hash != result.Hash {
				t.Fatal("schema changed semantic output hash")
			}
			hash = result.Hash
			slices.Reverse(entries)
			reordered, err := compileFixture(t, c, root, entries)
			if err != nil || !reflect.DeepEqual(result, reordered) {
				t.Fatal("LDAP ordering changed compilation", err)
			}
		})
	}
}

func TestCompilerSourceAndOptionSemantics(t *testing.T) {
	for _, test := range []struct{ value, key, wantType, what string }{
		{"host:/exports/&", "team", "nfs", "host:/exports/team"},
		{`"host:/quoted space/\&/&"`, "space key", "nfs", "host:/quoted space/&/space key"},
		{"-fstype=nfs4 [fe80::1%eth0]:/export", "team", "nfs4", "[fe80::1%eth0]:/export"},
		{"-fstype=cifs ://server/share", "team", "cifs", "//server/share"},
		{"-fstype=ext4 :/dev/archive", "team", "ext4", "/dev/archive"},
		{"-fstype=xfs :/dev/archive", "team", "xfs", "/dev/archive"},
		{"-fstype=btrfs :/dev/archive", "team", "btrfs", "/dev/archive"},
		{"-fstype=iso9660 :/dev/archive", "team", "iso9660", "/dev/archive"},
		{"-fstype=none,bind :/source", "team", "none", "/source"},
	} {
		t.Run(test.value, func(t *testing.T) {
			c, root, entries := compilerFixture(t, "rfc2307bis", nil)
			set(entries[3], "automountKey", test.key)
			set(entries[3], "automountInformation", test.value)
			result, err := compileFixture(t, c, root, entries)
			if err != nil || result.Mounts[0].Where != "/srv/"+test.key || result.Mounts[0].Type != test.wantType || result.Mounts[0].What != test.what {
				t.Fatal("filesystem/location/key semantics lost", result, err)
			}
		})
	}
	c, root, entries := compilerFixture(t, "rfc2307bis", nil)
	set(entries[2], "automountInformation", "auto.data -fstype=ext4,ro,rw --timeout=0")
	set(entries[3], "automountInformation", "-fstype=nfs4,ro,rw host:/&")
	result, err := compileFixture(t, c, root, entries)
	if err != nil || result.Mounts[0].Type != "nfs4" || result.Mounts[0].IdleTimeout != 0 ||
		!reflect.DeepEqual(result.Mounts[0].Options, []Option{{"ro", "", false}, {"rw", "", false}, {"ro", "", false}, {"rw", "", false}}) {
		t.Fatal("last-wins/ordered inheritance changed", result, err)
	}
}

func TestCompilerSnapshotOnlyReferenceResolution(t *testing.T) {
	for _, ref := range []string{"auto.data", `"ldap:CN=Data,OU=Linux,OU=Automount,DC=example,DC=test"`, `"ldap,sun:cn=data,ou=linux,ou=automount,dc=EXAMPLE,dc=TEST"`} {
		c, root, entries := compilerFixture(t, "rfc2307bis", nil)
		set(entries[2], "automountInformation", ref)
		if _, err := compileFixture(t, c, root, entries); err != nil {
			t.Fatal(ref, err)
		}
	}
	for ref, category := range map[string]error{
		"auto.absent": ErrReference, "ldap:CN=Data,OU=Other,DC=example,DC=test": ErrReference,
		"ldap:broken": ErrReference, "auto.master": ErrUnsupported, "ldap:CN=Master," + fixtureBase: ErrUnsupported,
		"ldap://server/OU=Maps": ErrUnsupported, "file:/etc/maps": ErrUnsupported, "program:/bin/run": ErrUnsupported,
		"nis:auto.data": ErrUnsupported, "sss:auto.data": ErrUnsupported, "ldap,amd:CN=Data," + fixtureBase: ErrUnsupported,
		"+auto.data": ErrUnsupported, "-hosts": ErrUnsupported, "/etc/maps": ErrUnsupported,
	} {
		c, root, entries := compilerFixture(t, "rfc2307bis", nil)
		set(entries[2], "automountInformation", ref)
		if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, category) {
			t.Fatal(ref, result, err)
		}
	}
	c, root, entries := compilerFixture(t, "rfc2307bis", nil)
	newDN := `CN=Data\,East+OU=Alias,` + fixtureBase
	entries[1].DN = newDN
	entries[3].DN = "CN=Entry," + newDN
	set(entries[2], "automountInformation", `"ldap:OU=Alias+CN=Data\\,East,`+fixtureBase+`"`)
	if _, err := compileFixture(t, c, root, entries); err != nil {
		t.Fatal("Sun escape and LDAP DN escape layers conflated", err)
	}
}

func TestCompilerRejectsKeysSourcesPathsAndUnreferencedEntries(t *testing.T) {
	for _, test := range []struct {
		key, value string
		direct     bool
		category   error
	}{
		{"*", "host:/a", false, ErrUnsupported},
		{"$USER", "host:/a", false, ErrUnsupported},
		{"+include", "host:/a", false, ErrUnsupported},
		{".", "host:/a", false, ErrUnsupported},
		{"..", "host:/a", false, ErrUnsupported},
		{"a/b", "host:/a", false, ErrUnsupported},
		{"team", "host:/a host2:/b", false, ErrUnsupported},
		{"team", "host1,host2:/a", false, ErrUnsupported},
		{"team", "host(5):/a", false, ErrUnsupported},
		{"team", "host:/a/$USER", false, ErrUnsupported},
		{"team", "!program", false, ErrUnsupported},
		{"team", "-fstype=amd host:/a", false, ErrUnsupported},
		{"team", "-fstype=none :/source", false, ErrUnsupported},
		{"team", "-fstype=nfs,bind host:/a", false, ErrUnsupported},
		{"team", "-fstype=ext4 /dev/archive", false, ErrSyntax},
		{"team", "-fstype=ext4 :/dev/../archive", false, ErrSyntax},
		{"team", "-fstype=cifs ://user:secret@server/share", false, ErrSyntax},
		{"/mnt/a/../b", "host:/a", true, ErrPolicy},
		{"/mnt//a", "host:/a", true, ErrPolicy},
		{"/mnt/a/", "host:/a", true, ErrPolicy},
		{"/mnt/./a", "host:/a", true, ErrPolicy},
		{"/", "host:/a", true, ErrPolicy},
		{"/mnt", "host:/a", true, ErrPolicy},
		{"/elsewhere/a", "host:/a", true, ErrPolicy},
		{"/srv2/a", "host:/a", true, ErrPolicy},
		{"relative", "host:/a", true, ErrPolicy},
	} {
		t.Run(test.key+test.value, func(t *testing.T) {
			c, root, entries := compilerFixture(t, "rfc2307bis", nil)
			if test.direct {
				set(entries[2], "automountKey", "/-")
			}
			set(entries[3], "automountKey", test.key)
			set(entries[3], "automountInformation", test.value)
			if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, test.category) {
				t.Fatal(result, err)
			}
		})
	}
	for _, value := range []string{"-browse host:/a", "host:/a host2:/b", "host:/a/$USER"} {
		c, root, entries := compilerFixture(t, "rfc2307bis", nil)
		entries = entries[1:]
		master := object("CN=EmptyMaster,"+fixtureBase, []string{"automountMap"}, map[string][]string{"automountMapName": {"auto.master"}})
		entries = append(entries, master)
		set(entries[1], "automountInformation", value)
		// The formerly selected master entry is now orphaned, so remove it.
		entries = slices.Delete(entries, 1, 2)
		set(entries[1], "automountInformation", value)
		if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrUnsupported) {
			t.Fatal("unused invalid map silently discarded", result, err)
		}
	}
	c, root, entries := compilerFixture(t, "rfc2307bis", nil)
	c.policy.AllowedFSTypes = []string{"nfs"}
	set(entries[3], "automountInformation", "-fstype=ext4 :/dev/archive")
	if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrPolicy) {
		t.Fatal("type allowlist ignored", err)
	}
}

func TestCompilerCriticalPathsAndTargetCollisions(t *testing.T) {
	for _, target := range []string{"/etc/adbind/maps", "/etc/systemd/system/unit", "/usr/share", "/boot/efi", "/dev/device", "/proc/test", "/sys/test", "/run/test", "/root/.ssh", "/var/run/test", "/var/lib/systemd/state", "/var/lib/dbus/data", "/var/lib/adbind/cache", "/var/log/adbind/log", "/var", "/srv/private/keytab"} {
		c, root, entries := compilerFixture(t, "rfc2307bis", nil)
		c.policy.AllowedMountRoots = []string{"/etc", "/usr", "/boot", "/dev", "/proc", "/sys", "/run", "/root", "/var", "/srv"}
		c.protected = append(c.protected, "/srv/private/keytab")
		set(entries[2], "automountKey", "/-")
		set(entries[3], "automountKey", target)
		if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrPolicy) {
			t.Fatal("critical target accepted", target, err)
		}
	}
	for _, pair := range [][2]string{{"/mnt/a", "/mnt/a"}, {"/mnt/a", "/mnt/a/b"}, {"/mnt/a-b", "/mnt/a"}} {
		c, root, entries := compilerFixture(t, "rfc2307bis", nil)
		set(entries[2], "automountKey", "/-")
		set(entries[3], "automountKey", pair[0])
		entries = append(entries, object("CN=Other,CN=Data,"+fixtureBase, []string{"automount"}, map[string][]string{"automountKey": {pair[1]}, "automountInformation": {"host:/other"}}))
		result, err := compileFixture(t, c, root, entries)
		if pair[0] == "/mnt/a-b" {
			if err != nil || len(result.Mounts) != 2 {
				t.Fatal("prefix sibling treated as nested", err)
			}
		} else if result != nil || err == nil {
			t.Fatal("collision accepted", pair, err)
		}
	}
	// Separate master references produce identical targets even though LDAP keys are unique.
	c, root, entries := compilerFixture(t, "rfc2307bis", nil)
	set(entries[2], "automountKey", "/-")
	set(entries[3], "automountKey", "/mnt/a")
	entries = append(entries, object("CN=Second,CN=Master,"+fixtureBase, []string{"automount"}, map[string][]string{"automountKey": {"/-"}, "automountInformation": {"auto.data"}}))
	if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrConflict) {
		t.Fatal("cross-master duplicate target accepted", err)
	}
}

func TestCompilerCredentialsAndEmptyMapPolicy(t *testing.T) {
	calls := 0
	verify := func(_ context.Context, path string) error {
		calls++
		if path != "/etc/adbind/mount-credentials/team" {
			t.Fatal("unsafe credential path reached host verifier")
		}
		return nil
	}
	c, root, entries := compilerFixture(t, "rfc2307bis", verify)
	set(entries[3], "automountInformation", "-fstype=cifs,credentials=/etc/adbind/mount-credentials/team ://server/share")
	if result, err := compileFixture(t, c, root, entries); err != nil || calls != 1 || result.Mounts[0].Options[0].Value != "/etc/adbind/mount-credentials/team" {
		t.Fatal(result, err, calls)
	}
	for _, value := range []string{"-fstype=cifs,credentials=/tmp/secret ://server/share", "-fstype=cifs,credentials=/etc/adbind/mount-credentials/../secret ://server/share", "-fstype=nfs,credentials=/etc/adbind/mount-credentials/team host:/a", "-fstype=cifs,credentials ://server/share"} {
		set(entries[3], "automountInformation", value)
		if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrCredentials) {
			t.Fatal("credential policy bypass", err)
		}
	}
	c.credentials = func(context.Context, string) error { return errors.New("never-expose-server-secret") }
	set(entries[3], "automountInformation", "-fstype=cifs,credentials=/etc/adbind/mount-credentials/team ://server/share")
	if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrCredentials) || strings.Contains(err.Error(), "never-expose") {
		t.Fatal("credential failure leaked or became success", err)
	}
	c, root, entries = compilerFixture(t, "rfc2307bis", nil)
	c.policy.AllowedFSTypes = []string{"nfs"}
	entries = entries[:3]
	set(entries[2], "automountInformation", "auto.data -fstype=ext4")
	if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrPolicy) {
		t.Fatal("empty referenced map bypassed master option policy", err)
	}
}

func TestCompilerValidationCancellationAndLimits(t *testing.T) {
	c, root, entries := compilerFixture(t, "rfc2307bis", nil)
	if _, err := c.mount(t.Context(), Entry{DN: "CN=missing"}, nil, nil); !errors.Is(err, ErrSchema) {
		t.Fatal("missing parsed mount record was not rejected", err)
	}
	snapshot, err := decodeSnapshot(c.policy, root, entries)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := c.Compile(ctx, snapshot); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled compiler succeeded", err)
	}
	for _, mutate := range []func(*Snapshot){func(s *Snapshot) { s.BaseDN = "OU=Other,DC=example,DC=test" }, func(s *Snapshot) { s.Maps[0].Entries[0].Information = "host:/changed" }, func(s *Snapshot) { s.Maps[0].GUID = [16]byte{} }} {
		next := *snapshot
		next.Maps = slices.Clone(snapshot.Maps)
		next.Maps[0].Entries = slices.Clone(snapshot.Maps[0].Entries)
		mutate(&next)
		if result, err := c.Compile(t.Context(), &next); result != nil || err == nil {
			t.Fatal("mutated or foreign snapshot accepted")
		}
	}
	if value, err := NewCompiler(nil, nil); value != nil || err == nil {
		t.Fatal("nil config accepted")
	}
	cfg := readerConfig(t, "")
	cfg.AutomountSync.Enabled = false
	if value, err := NewCompiler(cfg, nil); value != nil || err == nil {
		t.Fatal("disabled compiler accepted")
	}
	for _, arg := range []struct {
		compiler *Compiler
		ctx      context.Context
		snapshot *Snapshot
	}{{nil, t.Context(), snapshot}, {c, nil, snapshot}, {c, t.Context(), nil}} {
		if value, err := arg.compiler.Compile(arg.ctx, arg.snapshot); value != nil || err == nil {
			t.Fatal("nil compilation inputs accepted")
		}
	}
	// A bounded LDAP hierarchy can expand to more than 10,000 mounts.
	c, root, _ = compilerFixture(t, "rfc2307bis", nil)
	_, entries = hierarchy("rfc2307bis", fixtureBase, 5001)
	entries = append(entries, object("CN=Second,CN=Master,"+fixtureBase, []string{"automount"}, map[string][]string{"automountKey": {"/mnt"}, "automountInformation": {"auto.data"}}))
	if value, err := compileFixture(t, c, root, entries); value != nil || !errors.Is(err, ErrLimit) {
		t.Fatal("mount expansion exceeded bound", err)
	}
}

func FuzzSnapshotReferencesAndOptions(f *testing.F) {
	for _, seed := range []string{"auto.data", "ldap:CN=Data," + fixtureBase, `"ldap:CN=Data\\,East,` + fixtureBase + `"`, `auto.data -fstype=cifs,password=secret`, "-hosts", "ldap://example/OU=Maps"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		c, root, entries := compilerFixture(t, "rfc2307bis", func(context.Context, string) error { return ErrCredentials })
		set(entries[2], "automountInformation", value)
		result, err := compileFixture(t, c, root, entries)
		if err != nil && result != nil {
			t.Fatal("failed candidate returned partial compilation")
		}
		if result != nil {
			for _, mount := range result.Mounts {
				if err := c.target(mount.Source.EntryDN, mount.Where); err != nil {
					t.Fatal("unsafe output")
				}
			}
		}
	})
}
