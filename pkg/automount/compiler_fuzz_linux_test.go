//go:build linux

package automount

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func FuzzMountSemantics(f *testing.F) {
	for _, seed := range [][2]string{
		{"team", "host:/&"},
		{"space key", `"host:/literal\&/&"`},
		{"café", `-fstype=nfs4,context="a,b" [2001:db8::1]:/export/&`},
		{"share", "-fstype=cifs,cred=/tmp/secret ://server/share"},
		{"team", "-fstype=cifs,pass2=secret ://server/share"},
		{"..", "host:/export"},
		{"*", "host:/export"},
		{"bind", "-fstype=none,bind :/"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, key, value string) {
		c, root, entries := compilerFixture(t, "sun", func(context.Context, string) error { return ErrCredentials })
		set(entries[3], "cn", key)
		set(entries[3], "automountInformation", value)
		result, err := compileFixture(t, c, root, entries)
		if err != nil && result != nil {
			t.Fatal("partial failed candidate")
		}
		if result != nil {
			for _, mount := range result.Mounts {
				if !slices.Contains(c.policy.AllowedFSTypes, mount.Type) || strings.ContainsAny(mount.What, "\r\n\x00") {
					t.Fatal("unsafe source or type")
				}
				if err := c.target(mount.Source.EntryDN, mount.Where); err != nil {
					t.Fatal("unsafe target")
				}
				for _, option := range mount.Options {
					if containsOption(option.Name, "fstype", "password", "pass", "passwd", "pass2", "password2", "credentials", "cred") {
						t.Fatal("unextracted type, password or unverified credentials")
					}
				}
			}
		}
	})
}
