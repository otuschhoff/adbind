//go:build linux

package automount

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCIFSCredentialAliasesCannotBypassPolicy(t *testing.T) {
	for _, name := range []string{"credentials", "cred"} {
		calls := 0
		c, root, entries := compilerFixture(t, "rfc2307bis", func(context.Context, string) error { calls++; return nil })
		set(entries[3], "automountInformation", "-fstype=cifs,"+name+"=/etc/adbind/mount-credentials/team ://server/share")
		if _, err := compileFixture(t, c, root, entries); err != nil || calls != 1 {
			t.Fatal("approved credential alias was not verified", name, err)
		}
		set(entries[3], "automountInformation", "-fstype=cifs,"+name+"=/tmp/secret ://server/share")
		if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrCredentials) || calls != 1 {
			t.Fatal("credential alias bypassed root-private path policy", name, err)
		}
	}
	c, root, entries := compilerFixture(t, "rfc2307bis", nil)
	set(entries[3], "automountInformation", "-fstype=cifs,username=user%never-expose-secret ://server/share")
	if result, err := compileFixture(t, c, root, entries); result != nil || !errors.Is(err, ErrPolicy) || strings.Contains(err.Error(), "never-expose") {
		t.Fatal("legacy embedded username/password accepted or exposed", err)
	}
}

func TestCompilerProtectsExplicitRuntimeResources(t *testing.T) {
	cfg := readerConfig(t, "")
	c, err := NewCompiler(cfg, nil, "/srv/private/config.yaml", "/mnt/instance-state")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/srv/private", "/srv/private/config.yaml", "/mnt/instance-state/units"} {
		if err := c.target("CN=fixture", target); !errors.Is(err, ErrPolicy) {
			t.Fatal("runtime resource overlap accepted", target, err)
		}
	}
	if _, err := NewCompiler(cfg, nil, make([]string, 65)...); !errors.Is(err, ErrLimit) {
		t.Fatal("protected resource list unbounded", err)
	}
	if _, err := NewCompiler(cfg, nil, "/"); err == nil {
		t.Fatal("ambiguous root resource accepted")
	}
}
