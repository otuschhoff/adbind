//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func sshPlan(policy string) string {
	return strings.Replace(strings.Replace(netgroupPlan("{}"), "  netgroups: {}", "  ssh: "+policy, 1), "kind: sssd-nss", "kind: sssd-ssh", 1)
}

const sshPolicy = "{users: {enabled: true, schema: openssh-lpk-ad, base_dn: 'OU=SSH,DC=example,DC=test'}}"

func TestSSHExplicitIndependentSourceAndExactAdmission(t *testing.T) {
	for _, policy := range []string{
		"null", "[]", "{}", "{users: null}", "{hosts: []}", "{users: {enabled: true}}",
		"{users: {schema: guessed}}", "{users: {schema: 123}}", "{users: {base_dn: 123}}", "{users: {enabled: 'true'}}",
		"{users: {base_dn: 'OU=SSH,DC=child,DC=example,DC=test'}}", "{users: {private_attribute: secret}}", "{arbitrary: true}",
	} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(sshPlan(policy))); err == nil {
			t.Fatal("invalid SSH policy accepted", policy)
		}
	}
	for _, budget := range []int64{netutil.FramedQuerySSHConnectionBytes - 1, netutil.FramedQuerySSHConnectionBytes} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", budget)+sshPlan(sshPolicy)))
		if (err == nil) != (budget == netutil.FramedQuerySSHConnectionBytes) {
			t.Fatal(budget, err)
		}
		if err != nil {
			continue
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil || settings.QuerySSH == nil || !settings.IdentityQueries[0].SSHUsers || settings.IdentityQueries[0].SSHHosts ||
			settings.IdentityQueries[0].Enumeration || !cfg.ReadOnlyQueriesEnabled() || !cfg.QueryDirectoryReadsEnabled() ||
			settings.AutomountSync != nil || cfg.WinbindEnabled() || cfg.LinuxLDAPProxyEnabled() {
			t.Fatal(settings, err)
		}
		snapshot := snapshotForTest(t, cfg)
		snapshot.IdentityQueries.SSH.Users.BaseDN = "OU=Other,DC=example,DC=test"
		if err := cfg.ValidateReload(snapshot); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("SSH policy live reload", err)
		}
		cfg.IdentityQueries.Endpoints[0].Enabled = false
		if cfg.QueryDirectoryReadsEnabled() {
			t.Fatal("disabled SSH activated directory reads")
		}
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte(strings.Replace(sshPlan(sshPolicy), "kind: sssd-ssh", "kind: sssd-nss", 1)))
	if err != nil || cfg.QueryDirectoryReadsEnabled() {
		t.Fatal("source implicitly enabled another endpoint", err)
	}
}
