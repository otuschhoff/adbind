//go:build !windows

package adctl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadComputerNameShortRules_ParsesRulesAndComments(t *testing.T) {
	tmpDir := t.TempDir()
	rulesPath := filepath.Join(tmpDir, "rules.txt")
	content := "# comment\n\n  labd1-dmz : e1d\nsite-edge:se\n"
	if err := os.WriteFile(rulesPath, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile rules: %v", err)
	}

	rules, err := loadComputerNameShortRules(rulesPath)
	if err != nil {
		t.Fatalf("loadComputerNameShortRules: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("len(rules) = %d, want 2", len(rules))
	}
	if rules[0].match != "labd1-dmz" || rules[0].replacement != "e1d" {
		t.Fatalf("rule[0] = %#v", rules[0])
	}
}

func TestDeriveComputerNameFromShortRules_UsesFirstValidShortenedName(t *testing.T) {
	tmpDir := t.TempDir()
	rulesPath := filepath.Join(tmpDir, "rules.txt")
	content := "mailgw:mail-gateway\nlabd1-dmz:e1d\n"
	if err := os.WriteFile(rulesPath, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile rules: %v", err)
	}

	candidate, ok, err := deriveComputerNameFromShortRules("labd1-dmz-mailgw1", rulesPath)
	if err != nil {
		t.Fatalf("deriveComputerNameFromShortRules: %v", err)
	}
	if !ok {
		t.Fatalf("expected a valid shortened name")
	}
	if candidate != "e1d-mailgw1" {
		t.Fatalf("candidate = %q, want %q", candidate, "e1d-mailgw1")
	}
}

func TestDeriveComputerNameFromShortRules_NoValidCandidate(t *testing.T) {
	tmpDir := t.TempDir()
	rulesPath := filepath.Join(tmpDir, "rules.txt")
	content := "labd1-dmz:environment1-dmz\n"
	if err := os.WriteFile(rulesPath, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile rules: %v", err)
	}

	_, ok, err := deriveComputerNameFromShortRules("labd1-dmz-mailgw1", rulesPath)
	if err != nil {
		t.Fatalf("deriveComputerNameFromShortRules: %v", err)
	}
	if ok {
		t.Fatalf("expected no valid shortened name")
	}
}
