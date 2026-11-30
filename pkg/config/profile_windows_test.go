package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeWindowsRejectsLinuxProfileBeforeDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("domain: {dns_domain: example.test}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfigPlan(nil, path); cfg != nil || err == nil || !strings.Contains(err.Error(), "unsupported on Windows") {
		t.Fatal("native Windows loaded Linux defaults", err)
	}
}
