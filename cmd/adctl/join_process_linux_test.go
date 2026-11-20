//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxShippedJoinPreSecretRefusals(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "adctl")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	if body, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build shipped controller: %v\n%s", err, body)
	}
	rules := filepath.Join(t.TempDir(), "malformed-rules")
	if err := os.WriteFile(rules, []byte("not a match:replacement rule\nbad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"join", "--computer-name", "ABCDEFGHIJKLMNOP"},
		{"join", "--computer-name", "HOST$"},
		{"join", "--computer-name", "host.example.com"},
		{"join", "--computer-name-short-rules", rules},
		{"join"},
		{"join", "--user", "admin"},
	} {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Stdin = strings.NewReader("")
		body, err := cmd.CombinedOutput()
		if err == nil || strings.Contains(string(body), "Joined ") || strings.Contains(string(body), "Admin password:") ||
			strings.Contains(string(body), "Admin user:") {
			t.Fatal("shipped controller prompted automation for secrets or reported success", args, err, string(body))
		}
		if !strings.Contains(string(body), "NetBIOS limit") && !strings.Contains(string(body), "without $") &&
			!strings.Contains(string(body), "without DNS labels") && !strings.Contains(string(body), "invalid rule") &&
			!strings.Contains(string(body), "interactive terminal") {
			t.Fatal("shipped controller returned no actionable pre-secret refusal", args, string(body))
		}
	}
}
