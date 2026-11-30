//go:build linux

package domain

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestSubIDMachineReadsRequireBothProviderAndNSSEndpoint(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nidentity_queries:\n"+
		"  subids: {enabled: true, schema: ipa-subid-ad, base_dn: 'OU=SubIDs,DC=example,DC=test'}\n"+
		"  endpoints:\n    - {name: nss, enabled: true, kind: sssd-nss, profile: debian12-amd64, path: /run/adbind/nss}\n"))
	if err != nil {
		t.Fatal(err)
	}
	domainCfg, enabled := BuildConfigFromApp(cfg, BootstrapOptions{})
	if !enabled || !domainCfg.LDAPProxyReads || cfg.LinuxLDAPProxyEnabled() || cfg.WinbindEnabled() || cfg.AutomountSyncEnabled() {
		t.Fatal("subID source depended on unrelated listener or host mutation")
	}
	for _, disable := range []func(*config.Config){
		func(c *config.Config) { c.IdentityQueries.SubIDs.Enabled = false },
		func(c *config.Config) { c.IdentityQueries.Endpoints[0].Enabled = false },
	} {
		next := cfg.Snapshot()
		disable(next)
		if domainCfg, _ := BuildConfigFromApp(next, BootstrapOptions{}); domainCfg.LDAPProxyReads {
			t.Fatal("disabled subID endpoint/provider activated machine source")
		}
	}
}
