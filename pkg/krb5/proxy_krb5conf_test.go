package krb5

import (
	"strings"
	"testing"
)

func TestBuildLocalKrb5Conf(t *testing.T) {
	content := buildLocalKrb5Conf("example.com", []string{"EXAMPLE.COM", "TRUSTED.NET"})

	checks := []string{
		"default_realm = EXAMPLE.COM",
		"EXAMPLE.COM = {",
		"TRUSTED.NET = {",
		"kdc = localhost",
		".example.com = EXAMPLE.COM",
		"trusted.net = TRUSTED.NET",
	}

	for _, check := range checks {
		if !strings.Contains(content, check) {
			t.Fatalf("expected config to contain %q", check)
		}
	}
}

func TestSyncLocalKrb5ConfForProxy_RequiresRunningProxy(t *testing.T) {
	setProxyServiceRunning(false)
	err := SyncLocalKrb5ConfForProxy("example.com")
	if err == nil {
		t.Fatalf("expected error when proxy service is not running")
	}
	if !strings.Contains(err.Error(), "not running") {
		t.Fatalf("expected not running error, got: %v", err)
	}
}
