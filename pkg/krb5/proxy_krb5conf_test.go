package krb5

import (
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/netutil"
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
	const stopped = "krb5 proxy service is not running"
	const running = "unowned Kerberos writes disabled; configure host_integration.kerberos"
	check := func(owner *Owner, want string) {
		t.Helper()
		if err := owner.SyncLocalKrb5ConfForProxy("example.com"); err == nil || err.Error() != want {
			t.Fatalf("proxy sync = %v, want %q", err, want)
		}
	}
	closeProxy := func(proxy *ProxyService) {
		t.Helper()
		if err := proxy.Close(); err != nil {
			t.Fatal(err)
		}
	}
	startProxy := func(owner *Owner) *ProxyService {
		t.Helper()
		tcp, udp := nettest.ListenPair(t)
		address := tcp.Addr().String()
		if err := tcp.Close(); err != nil {
			t.Fatal(err)
		}
		if err := udp.Close(); err != nil {
			t.Fatal(err)
		}
		proxy, err := owner.StartProxyServiceWithLimits(address, netutil.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeProxy(proxy) })
		return proxy
	}
	owner, other := new(Owner), new(Owner)
	check(owner, stopped)
	first := startProxy(owner)
	check(owner, running)
	check(other, stopped)

	second := startProxy(owner)
	closeProxy(first)
	closeProxy(first)
	check(owner, running)
	closeProxy(second)
	check(owner, stopped)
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

func TestKrb5ConfNilOwnerAndInjectionSafety(t *testing.T) {
	var nilOwner *Owner
	if err := nilOwner.SyncLocalKrb5ConfForProxy("example.com"); err == nil {
		t.Fatal("nil Owner SyncLocalKrb5ConfForProxy succeeded")
	}
	if _, err := nilOwner.BuildDirectKrb5ConfFromTopology("example.com"); err == nil {
		t.Fatal("nil Owner BuildDirectKrb5ConfFromTopology succeeded")
	}

	owner := new(Owner)
	for _, bad := range []string{"example.com\n[evil]", "example.com=bad", "example.com{x}"} {
		if _, err := owner.BuildDirectKrb5ConfFromTopology(bad); err == nil {
			t.Fatalf("BuildDirectKrb5ConfFromTopology(%q) accepted delimiter/control char", bad)
		}
	}

	content := buildDirectKrb5Conf(
		"example.com",
		[]string{"EXAMPLE.COM", "EVIL\nREALM"},
		map[string][]string{
			"EXAMPLE.COM": {"dc1.example.com", "dc2.example.com\n  kdc = evil.invalid", "dc3=bad"},
			"EVIL\nREALM": {"evil.invalid"},
		},
	)
	if strings.Contains(content, "evil.invalid") || strings.Contains(content, "EVIL") || strings.Contains(content, "dc3=bad") {
		t.Fatalf("injected krb5.conf token leaked into output:\n%s", content)
	}
	if !strings.Contains(content, "kdc = dc1.example.com") {
		t.Fatalf("valid KDC missing from output:\n%s", content)
	}
}
