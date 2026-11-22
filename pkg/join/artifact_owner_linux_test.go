//go:build linux

package join

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestJoinArtifactRefusesRedirectAndPreservesRuntimeOwner(t *testing.T) {
	root := openJoinFixtureRoot(t, t.TempDir())
	if err := root.Chmod(".", 0o700); err != nil {
		t.Fatal(err)
	}
	dir := root.Name()
	path := filepath.Join(dir, "keytab")
	if err := root.WriteFile("keytab", []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	redirect := filepath.Join(dir, "redirect")
	if err := os.Symlink(path, redirect); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomically(redirect, []byte("after"), 0o600); err == nil {
		t.Fatal("redirected active artifact was replaced")
	}
	if os.Geteuid() != 0 {
		return
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := loadExistingKeytab(path); err == nil {
		t.Fatal("malformed runtime-owned keytab became valid")
	}
	if err := writeFileAtomically(path, []byte("after"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		t.Fatalf("expected Unix file metadata, got %T", info.Sys())
	}
	body, err := root.ReadFile("keytab")
	if err != nil || !bytes.Equal(body, []byte("after")) || stat.Uid != 65534 || stat.Gid != 65534 || info.Mode().Perm() != 0o600 {
		t.Fatal("publication broke runtime owner or private permissions", err)
	}
}
