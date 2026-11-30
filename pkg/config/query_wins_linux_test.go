//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func winsPlan(policy string) string {
	plan := strings.Replace(netgroupPlan("{}"), "  netgroups: {}", "  wins: "+policy, 1)
	return strings.Replace(plan, "kind: sssd-nss", "kind: winbind", 1)
}

const winsPolicy = "{enabled: true, server: '192.0.2.1:137', allowed_reverse_networks: ['192.0.2.0/24']}"

func TestWINSExplicitLiteralSourceAndReverseAuthority(t *testing.T) {
	for _, policy := range []string{
		"null", "[]", "{enabled: true}", "{server: 123}", "{server: 'wins.example.test:137', allowed_reverse_networks: ['192.0.2.0/24']}",
		"{server: '192.0.2.1:137'}", "{server: '192.0.2.1:137', allowed_reverse_networks: []}", "{allowed_reverse_networks: '192.0.2.0/24'}",
		"{enabled: 'true'}", "{broadcast: true}", "{allowed_reverse_networks: [123]}",
	} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(winsPlan(policy))); err == nil {
			t.Fatal("invalid WINS policy", policy)
		}
	}
	for _, budget := range []int64{netutil.FramedQueryConnectionBytes - 1, netutil.FramedQueryConnectionBytes} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", budget)+winsPlan(winsPolicy)))
		if (err == nil) != (budget == netutil.FramedQueryConnectionBytes) {
			t.Fatal("WINS bypassed existing framed admission", budget, err)
		}
		if err != nil {
			continue
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil || settings.QueryWINS == nil || len(settings.IdentityQueries) != 1 || !settings.IdentityQueries[0].WINS ||
			cfg.QueryDirectoryReadsEnabled() || cfg.WinbindEnabled() || cfg.AutomountSyncEnabled() {
			t.Fatal("WINS coupled LDAP source, legacy handler or host mutation", settings, err)
		}
		plan := snapshotForTest(t, cfg)
		plan.IdentityQueries.WINS.Server = "192.0.2.2:137"
		if reloadErr := cfg.ValidateReload(plan); reloadErr == nil || !strings.Contains(reloadErr.Error(), "restart required") {
			t.Fatal("live network authority change", reloadErr)
		}
		plan.IdentityQueries.WINS.AllowedReverseNetworks[0] = "198.51.100.0/24"
		if cfg.IdentityQueries.WINS.AllowedReverseNetworks[0] != "192.0.2.0/24" {
			t.Fatal("snapshot aliases reverse-target authority")
		}
		policy, err := cfg.EffectiveQueryWINS()
		if err != nil {
			t.Fatal(err)
		}
		policy.AllowedReverseNetworks[0] = "198.51.100.0/24"
		if cfg.IdentityQueries.WINS.AllowedReverseNetworks[0] != "192.0.2.0/24" {
			t.Fatal("effective policy aliases mutable source")
		}
		cfg.IdentityQueries.Endpoints[0].Kind = "sssd-nss"
		endpoints, err := cfg.EffectiveQueryEndpoints()
		if err != nil || endpoints[0].WINS {
			t.Fatal("non-native endpoint advertised WINS", endpoints, err)
		}
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte(winsPlan("{}")))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil || settings.QueryWINS != nil || settings.IdentityQueries[0].WINS {
		t.Fatal("default enabled WINS", settings, err)
	}
}
