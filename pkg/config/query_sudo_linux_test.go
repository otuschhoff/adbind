//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func sudoPlan(policy string) string {
	return strings.Replace(strings.Replace(netgroupPlan("{}"), "  netgroups: {}", "  sudo: "+policy, 1), "kind: sssd-nss", "kind: sssd-sudo", 1)
}

const sudoPolicy = "{enabled: true, schema: sudo-ldap-ad, base_dn: 'OU=Sudo,DC=example,DC=test'}"

func TestSudoExplicitIndependentPolicyAndExactAdmission(t *testing.T) {
	for _, policy := range []string{
		"null", "[]", "{}", "{enabled: true}", "{schema: guessed}", "{schema: 123}", "{base_dn: 123}", "{enabled: 'true'}",
		"{base_dn: 'OU=Sudo,DC=child,DC=example,DC=test'}", "{private_attribute: secret}",
	} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(sudoPlan(policy))); err == nil {
			t.Fatal("invalid source policy", policy)
		}
	}
	for _, n := range []int64{netutil.FramedQuerySudoConnectionBytes - 1, netutil.FramedQuerySudoConnectionBytes} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", n)+sudoPlan(sudoPolicy)))
		if (err == nil) != (n == netutil.FramedQuerySudoConnectionBytes) {
			t.Fatal(n, err)
		}
		if err != nil {
			continue
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil || settings.QuerySudo == nil || !settings.IdentityQueries[0].Sudo || settings.IdentityQueries[0].Enumeration ||
			!cfg.QueryDirectoryReadsEnabled() || !cfg.ReadOnlyQueriesEnabled() || cfg.WinbindEnabled() || cfg.AutomountSyncEnabled() {
			t.Fatal(settings, err)
		}
		next := snapshotForTest(t, cfg)
		next.IdentityQueries.Sudo.BaseDN = "OU=Other,DC=example,DC=test"
		if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("source live reload", err)
		}
		cfg.IdentityQueries.Endpoints[0].Enabled = false
		if cfg.QueryDirectoryReadsEnabled() {
			t.Fatal("disabled endpoint activated source")
		}
	}
}
