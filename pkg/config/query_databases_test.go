//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestDatabasePoliciesAndExactAdditiveAdmission(t *testing.T) {
	for _, family := range []string{"services", "hosts", "networks"} {
		for _, policy := range []string{
			"null", "[]", "{enabled: 'true'}", "{enabled: true}", "{schema: rfc2307}", "{schema: 1234}", "{base_dn: 1234}",
			"{enabled: true, schema: rfc2307-ad, base_dn: 'OU=DB,DC=child,DC=example,DC=test'}", "{schema: rfc2307-ad, custom: guessed}",
		} {
			body := strings.Replace(netgroupPlan("{}"), "  netgroups: {}", "  "+family+": "+policy, 1)
			if _, err := ParseOfflineConfigPlan(nil, []byte(body)); err == nil {
				t.Fatal("invalid database source accepted", family, policy)
			}
		}
		body := strings.Replace(netgroupPlan("{}"), "  netgroups: {}", "  "+family+": {enabled: true, schema: rfc2307-ad, base_dn: 'OU=DB,DC=example,DC=test'}", 1)
		for _, budget := range []int64{(4 << 20) - 1, 4 << 20} {
			input := fmt.Sprintf("service_limits: {max_bytes: %d}\n", budget) + body
			cfg, err := ParseOfflineConfigPlan(nil, []byte(input))
			if (err == nil) != (budget == 4<<20) {
				t.Fatal("database reservation mismatch", family, budget, err)
			}
			if err != nil {
				continue
			}
			settings, err := cfg.EffectiveLinuxSettings()
			if err != nil || !cfg.QueryDirectoryReadsEnabled() || settings.IdentityQueries[0].Enumeration {
				t.Fatal(settings, err)
			}
			next := snapshotForTest(t, cfg)
			next.IdentityQueries.Services.BaseDN = "OU=Changed,DC=example,DC=test"
			if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
				t.Fatal("source live-reloaded", err)
			}
			cfg.IdentityQueries.Endpoints[0].Enabled = false
			if cfg.QueryDirectoryReadsEnabled() {
				t.Fatal("disabled endpoint created machine source")
			}
		}
		native := strings.Replace(body, "kind: sssd-nss", "kind: winbind", 1)
		cfg, err := ParseOfflineConfigPlan(nil, []byte("service_limits: {max_bytes: 2097152}\n"+native))
		if err != nil {
			t.Fatal("native endpoint inherited NSS database reservation", err)
		}
		endpoints, err := cfg.EffectiveQueryEndpoints()
		if err != nil || endpoints[0].Services || endpoints[0].Hosts || endpoints[0].Networks || cfg.QueryDirectoryReadsEnabled() {
			t.Fatal(endpoints, err)
		}
	}
	body := netgroupPlan("{enabled: true, schema: rfc2307, base_dn: 'OU=DB,DC=example,DC=test'}")
	body = strings.Replace(body, "  endpoints:", "  enumeration: {enabled: true}\n  services: {enabled: true, schema: rfc2307-ad, base_dn: 'OU=DB,DC=example,DC=test'}\n  hosts: {enabled: true, schema: rfc2307-ad, base_dn: 'OU=DB,DC=example,DC=test'}\n  networks: {enabled: true, schema: rfc2307-ad, base_dn: 'OU=DB,DC=example,DC=test'}\n  endpoints:", 1)
	required := netutil.FramedQueryEnumerationConnectionBytes + netutil.FramedQueryNetgroupWorkingBytes + 3*netutil.FramedQueryDatabaseWorkingBytes
	for _, budget := range []int64{required - 1, required} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", budget)+body)); (err == nil) != (budget == required) {
			t.Fatal("combined cursor/source reservation mismatch", budget, err)
		}
	}
}
