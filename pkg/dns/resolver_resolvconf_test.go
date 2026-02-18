package dns

import (
	"strings"
	"testing"
)

func TestPrependProxyNameserver(t *testing.T) {
	result := prependProxyNameserver([]string{"8.8.8.8", "127.0.0.1", "1.1.1.1"})
	if len(result) != 3 {
		t.Fatalf("expected 3 nameservers, got %v", result)
	}
	if result[0] != "0" {
		t.Fatalf("expected 0 first, got %v", result)
	}
	if result[1] != "8.8.8.8" || result[2] != "1.1.1.1" {
		t.Fatalf("expected original nameservers preserved after 0, got %v", result)
	}
}

func TestBuildOrderedSearchDomains_PrimaryAlwaysFirst(t *testing.T) {
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		"example.com":      {"192.168.1.10"},
		"trusted.local":    {"198.51.100.10"},
		"legacy.internal":  {},
		"other-trusted.net": {"203.0.113.10"},
	}})
	defer SetDCRouterDNSProvider(nil)

	ordered := buildOrderedSearchDomains("example.com", []string{"legacy.internal", "trusted.local", "example.com"})
	if len(ordered) < 3 {
		t.Fatalf("expected at least 3 search domains, got %v", ordered)
	}
	if ordered[0] != "example.com" {
		t.Fatalf("expected primary domain first, got %v", ordered)
	}

	joined := strings.Join(ordered, ",")
	if !strings.Contains(joined, "trusted.local") {
		t.Fatalf("expected trusted.local included, got %v", ordered)
	}
	if !strings.Contains(joined, "other-trusted.net") {
		t.Fatalf("expected other-trusted.net included, got %v", ordered)
	}
	if ordered[len(ordered)-1] != "legacy.internal" {
		t.Fatalf("expected legacy search domain moved to end, got %v", ordered)
	}
}

func TestRenderResolvConf(t *testing.T) {
	content := renderResolvConf(
		[]string{"# preserved", "options timeout:2"},
		[]string{"0", "8.8.8.8"},
		[]string{"example.com", "trusted.local"},
	)

	checks := []string{
		"# preserved",
		"options timeout:2",
		"nameserver 0",
		"nameserver 8.8.8.8",
		"search example.com trusted.local",
	}

	for _, check := range checks {
		if !strings.Contains(content, check) {
			t.Fatalf("expected resolv.conf content to contain %q", check)
		}
	}
}

func TestRemoveProxyNameserverFromContent(t *testing.T) {
	original := "# header\nnameserver 0\nnameserver 8.8.8.8\nsearch example.com\n"
	updated, changed := removeProxyNameserverFromContent(original)
	if !changed {
		t.Fatalf("expected changed=true")
	}
	if strings.Contains(updated, "nameserver 0") {
		t.Fatalf("expected nameserver 0 removed, got: %q", updated)
	}
	if !strings.Contains(updated, "nameserver 8.8.8.8") {
		t.Fatalf("expected other nameserver preserved")
	}
	if !strings.Contains(updated, "search example.com") {
		t.Fatalf("expected search line preserved")
	}
}
