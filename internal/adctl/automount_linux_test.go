//go:build linux

package adctl

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/config"
)

func TestAutomountCleanupDoesNotResolveCredentials(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config.yaml")
	body := "domain: {dns_domain: example.test}\nkerberos: {keytab: /absent.keytab, join_identity_file: /absent.identity, principal: MACHINE$@EXAMPLE.TEST}\n" +
		"automount_sync: {enabled: false}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	cmd := newAutomountCommand(nil, automountCommandDependencies{
		root: func() bool { return true },
		plan: func(context.Context, *config.Config, string) (automount.LivePlanResult, error) {
			t.Fatal("cleanup read AD")
			return automount.LivePlanResult{}, nil
		},
		cleanup: func(context.Context) (automount.ReconcileResult, error) {
			called = true
			return automount.ReconcileResult{State: "clean", ChangedUnits: 2, Reloads: 1}, nil
		},
	})
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"cleanup", "--config", path})
	if err := cmd.ExecuteContext(t.Context()); err != nil || !called || output.String() != "{\"state\":\"clean\",\"removed_units\":2,\"reloads\":1}\n" {
		t.Fatal(output.String(), err)
	}
}

func TestAutomountCommandsEnforceAuthorityArgumentsAndErrors(t *testing.T) {
	for _, operation := range []string{"plan", "cleanup"} {
		cmd := newAutomountCommand(nil, automountCommandDependencies{root: func() bool { return false }})
		cmd.SetArgs([]string{operation, "--config", "/absent.config"})
		if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "requires root") {
			t.Fatal(err)
		}
		cmd = newAutomountCommand(nil, automountCommandDependencies{root: func() bool { return true }})
		cmd.SetArgs([]string{operation, "unexpected"})
		if err := cmd.ExecuteContext(t.Context()); err == nil {
			t.Fatal("extra arguments accepted")
		}
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("domain: {dns_domain: example.test}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expected := errors.New("cleanup failed")
	cmd := newAutomountCommand(nil, automountCommandDependencies{
		root:    func() bool { return true },
		cleanup: func(context.Context) (automount.ReconcileResult, error) { return automount.ReconcileResult{}, expected },
	})
	cmd.SetArgs([]string{"cleanup", "--config", path})
	if err := cmd.ExecuteContext(t.Context()); !errors.Is(err, expected) {
		t.Fatal(err)
	}
}
