package krb5

import (
	"strings"
	"testing"
)

func TestBuildLocalKrb5Conf(t *testing.T) {
	content := buildLocalKrb5Conf("example.com", []string{"EXAMPLE.COM", "TRUSTED.NET"})

	checks := []string{
		"default_realm = EXAMPLE.COM",
		"default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96",
		"default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96",
		"permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96",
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
	if err := SyncLocalKrb5ConfForProxy("example.com"); err == nil || err.Error() != "krb5 proxy service is not running" {
		t.Fatalf("expected not running error, got: %v", err)
	}
	setProxyServiceRunning(true)
	t.Cleanup(func() { setProxyServiceRunning(false) })
	if err := SyncLocalKrb5ConfForProxy("example.com"); err == nil || err.Error() != "unowned Kerberos writes disabled; configure host_integration.kerberos" {
		t.Fatalf("running proxy must still refuse unowned writes, got: %v", err)
	}
}

func TestBuildDirectKrb5Conf_UsesExplicitKDCs(t *testing.T) {
	content := buildDirectKrb5Conf(
		"example.com",
		[]string{"EXAMPLE.COM", "TRUSTED.NET"},
		map[string][]string{
			"EXAMPLE.COM":   {"dc1.example.com", "dc2.example.com"},
			"TRUSTED.NET":   {"kdc1.trusted.net"},
			"MISSING.ORG":   {"ignored"},
			"EXAMPLE.IGN":   nil,
			"TRUSTED.EMPTY": {},
		},
	)

	if strings.Contains(content, "kdc = localhost") {
		t.Fatalf("expected direct config to not contain localhost routing")
	}

	checks := []string{
		"default_realm = EXAMPLE.COM",
		"default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96",
		"default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96",
		"permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96",
		"EXAMPLE.COM = {",
		"kdc = dc1.example.com",
		"kdc = dc2.example.com",
		"TRUSTED.NET = {",
		"kdc = kdc1.trusted.net",
		".example.com = EXAMPLE.COM",
		"trusted.net = TRUSTED.NET",
	}

	for _, check := range checks {
		if !strings.Contains(content, check) {
			t.Fatalf("expected config to contain %q", check)
		}
	}
}
