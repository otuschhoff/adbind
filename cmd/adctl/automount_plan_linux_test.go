//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/config"
)

func TestAutomountPlanUsesLiveBoundaryAndStructuredOutput(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.yaml")
	body := "domain: {dns_domain: example.test}\n" +
		"kerberos: {keytab: '" + filepath.Join(root, "absent.keytab") + "', principal: MACHINE$@EXAMPLE.TEST}\n" +
		"automount_sync: {enabled: true, base_dn: 'OU=Linux,DC=example,DC=test', allowed_mount_roots: [/srv]}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	cmd := newAutomountCommand(automountCommandDependencies{
		root: func() bool { return true },
		cleanup: func(context.Context) (automount.ReconcileResult, error) {
			t.Fatal("plan cleaned up")
			return automount.ReconcileResult{}, nil
		},
		plan: func(_ context.Context, cfg *config.Config, protectedPath string) (automount.LivePlanResult, error) {
			called = true
			if !cfg.AutomountSyncEnabled() || protectedPath != path {
				t.Fatal("missing live policy or protected path")
			}
			return automount.LivePlanResult{
				DesiredHash: "candidate", Additions: []string{"srv-data.mount"},
				Changes: []string{}, Removals: []string{}, PendingTargets: []string{},
			}, nil
		},
	})
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"plan", "--config", path})
	if err := cmd.ExecuteContext(t.Context()); err != nil || !called {
		t.Fatal(err)
	}
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(output.Bytes(), &shape); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"desired_hash", "applied_hash", "source_hash", "policy_hash", "additions", "changes", "removals", "pending_targets", "removal_confirmation_required"} {
		if _, exists := shape[key]; !exists {
			t.Fatal("missing plan field", key, output.String())
		}
	}
	if len(shape) != 9 {
		t.Fatal("private or unexpected fields in plan", output.String())
	}
}
