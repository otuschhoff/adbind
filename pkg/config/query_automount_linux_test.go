//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func autofsPlan(policy string) string {
	return strings.Replace(strings.Replace(netgroupPlan("{}"), "  netgroups: {}", "  automount: "+policy, 1), "kind: sssd-nss", "kind: sssd-autofs", 1)
}

const autofsPolicy = "{enabled: true, schema: rfc2307bis, base_dn: 'OU=Maps,DC=example,DC=test', master_map: auto.master}"

func TestAutofsRequiresIndependentExplicitPolicyAndExactReservation(t *testing.T) {
	for _, policy := range []string{
		"null", "[]", "{}", "{enabled: true}", "{enabled: 'true'}",
		"{enabled: true, schema: nis, base_dn: 'OU=Maps,DC=example,DC=test'}",
		"{schema: guessed}", "{schema: 123}", "{master_map: 123}", "{base_dn: 123}",
		"{master_map: auto/master}", "{master_map: 'auto.master@example.test'}",
		"{base_dn: 'OU=Maps,DC=child,DC=example,DC=test'}", "{base_dn: 'CN=Maps,DC=example,DC=test'}",
		"{master_map: 'bad\nname'}", "{enabled: false, arbitrary: true}",
	} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(autofsPlan(policy))); err == nil {
			t.Fatal("invalid autofs source accepted", policy)
		}
	}
	for _, budget := range []int64{netutil.FramedQueryAutofsConnectionBytes - 1, netutil.FramedQueryAutofsConnectionBytes} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", budget)+autofsPlan(autofsPolicy)))
		if (err == nil) != (budget == netutil.FramedQueryAutofsConnectionBytes) {
			t.Fatal("exact admission threshold", budget, err)
		}
		if err != nil {
			continue
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil || settings.AutomountSync != nil || settings.QueryAutomount == nil || !settings.QueryAutomount.Enabled ||
			!settings.IdentityQueries[0].Automount || settings.IdentityQueries[0].Enumeration ||
			!cfg.QueryDirectoryReadsEnabled() || !cfg.ReadOnlyQueriesEnabled() || cfg.AutomountSyncEnabled() || cfg.WinbindEnabled() || cfg.LinuxLDAPProxyEnabled() {
			t.Fatal("autofs coupled host effects/listeners", settings, err)
		}
		next := snapshotForTest(t, cfg)
		next.IdentityQueries.Automount.MasterMap = "auto.changed"
		if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("provider policy live-reloaded", err)
		}
		cfg.IdentityQueries.Endpoints[0].Enabled = false
		if cfg.QueryDirectoryReadsEnabled() {
			t.Fatal("disabled endpoint activated protected source")
		}
	}
	for _, schema := range []string{"rfc2307bis", "nis", "sun"} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(autofsPlan(strings.Replace(autofsPolicy, "rfc2307bis", schema, 1)))); err != nil {
			t.Fatal(schema, err)
		}
	}
	nss := strings.Replace(autofsPlan(autofsPolicy), "kind: sssd-autofs", "kind: sssd-nss", 1)
	cfg, err := ParseOfflineConfigPlan(nil, []byte("service_limits: {max_bytes: 2097152}\n"+nss))
	if err != nil {
		t.Fatal("NSS inherited autofs admission", err)
	}
	endpoints, err := cfg.EffectiveQueryEndpoints()
	if err != nil || endpoints[0].Automount || cfg.QueryDirectoryReadsEnabled() {
		t.Fatal(endpoints, err)
	}
}
