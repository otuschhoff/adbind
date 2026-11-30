//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func subidPlan(policy string) string {
	return strings.Replace(netgroupPlan("{}"), "  netgroups: {}", "  subids: "+policy, 1)
}

const subidPolicy = "{enabled: true, schema: ipa-subid-ad, base_dn: 'OU=SubIDs,DC=example,DC=test'}"

func TestSubIDsExplicitPolicyProfileAndAdmission(t *testing.T) {
	for _, policy := range []string{
		"null", "[]", "{enabled: true}", "{schema: guessed}", "{schema: 123}", "{base_dn: 123}", "{enabled: 'true'}",
		"{base_dn: 'OU=SubIDs,DC=child,DC=example,DC=test'}", "{ranges: [1, 2]}", "{enabled: true, schema: ipa-subid-ad}",
	} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(subidPlan(policy))); err == nil {
			t.Fatal("invalid source policy", policy)
		}
	}
	reservation := netutil.FramedQueryConnectionBytes + netutil.FramedQuerySubIDWorkingBytes
	for _, n := range []int64{reservation - 1, reservation} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", n)+subidPlan(subidPolicy)))
		if (err == nil) != (n == reservation) {
			t.Fatal(n, err)
		}
		if err != nil {
			continue
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil || settings.QuerySubIDs == nil || !settings.IdentityQueries[0].SubIDs ||
			!cfg.QueryDirectoryReadsEnabled() || !cfg.ReadOnlyQueriesEnabled() || cfg.WinbindEnabled() || cfg.AutomountSyncEnabled() {
			t.Fatal(settings, err)
		}
		next := snapshotForTest(t, cfg)
		next.IdentityQueries.SubIDs.BaseDN = "OU=Other,DC=example,DC=test"
		if reloadErr := cfg.ValidateReload(next); reloadErr == nil || !strings.Contains(reloadErr.Error(), "restart required") {
			t.Fatal("source live reload", reloadErr)
		}
		cfg.IdentityQueries.Endpoints[0].Profile = "ubuntu2204-amd64"
		if _, endpointsErr := cfg.EffectiveQueryEndpoints(); endpointsErr == nil {
			t.Fatal("unqualified frozen client enabled")
		}
		cfg.IdentityQueries.Endpoints[0].Enabled = false
		if cfg.QueryDirectoryReadsEnabled() {
			t.Fatal("disabled endpoint activated source")
		}
		endpoints, err := cfg.EffectiveQueryEndpoints()
		if err != nil || endpoints[0].SubIDs {
			t.Fatal("disabled unqualified tuple advertised subID availability", endpoints, err)
		}
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte(subidPlan("{}")))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil || settings.QuerySubIDs != nil || settings.IdentityQueries[0].SubIDs || cfg.QueryDirectoryReadsEnabled() {
		t.Fatal("default activated source", settings, err)
	}
}
