//go:build linux

package domain

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestAutomountMachineReadsDoNotRequireLDAPListener(t *testing.T) {
	for _, listener := range []bool{false, true} {
		fields := "domain: {dns_domain: example.test}\nwinbind: {enabled: false}\n" +
			"automount_sync: {enabled: true, base_dn: 'OU=Maps,DC=example,DC=test', allowed_mount_roots: [/srv]}\n"
		if listener {
			fields += "listeners: {ldap: {enabled: true}}\n"
		}
		cfg, err := config.ParseOfflineConfigPlan(nil, []byte(fields))
		if err != nil {
			t.Fatal(err)
		}
		domainCfg, enabled := BuildConfigFromApp(cfg, BootstrapOptions{})
		if !enabled || !domainCfg.LDAPProxyReads || cfg.LinuxLDAPProxyEnabled() != listener {
			t.Fatal("machine read pool coupled to listener activation")
		}
		cfg.AutomountSync.Enabled = false
		domainCfg, _ = BuildConfigFromApp(cfg, BootstrapOptions{})
		if domainCfg.LDAPProxyReads != listener {
			t.Fatal("disabled sync changed legacy read policy")
		}
	}
}

func TestNetgroupMachineReadsRequireExplicitProviderAndNSSOptIn(t *testing.T) {
	body := "domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nidentity_queries:\n" +
		"  netgroups: {enabled: true, schema: rfc2307, base_dn: 'OU=Netgroups,DC=example,DC=test'}\n" +
		"  endpoints:\n    - {name: nss, enabled: true, kind: sssd-nss, profile: debian12-amd64, path: /run/adbind/nss}\n"
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	domainCfg, enabled := BuildConfigFromApp(cfg, BootstrapOptions{})
	if !enabled || !domainCfg.LDAPProxyReads || cfg.LinuxLDAPProxyEnabled() || cfg.AutomountSyncEnabled() {
		t.Fatal("netgroup source requires an unrelated listener/automount worker")
	}
	for _, disable := range []func(*config.Config){
		func(c *config.Config) { c.IdentityQueries.Netgroups.Enabled = false },
		func(c *config.Config) { c.IdentityQueries.Endpoints[0].Enabled = false },
	} {
		next := cfg.Snapshot()
		disable(next)
		if domainCfg, _ := BuildConfigFromApp(next, BootstrapOptions{}); domainCfg.LDAPProxyReads {
			t.Fatal("disabled netgroup endpoint/provider changed protected read eligibility")
		}
	}
}

func TestOptionalLinuxPolicyCannotStartLegacyInfrastructure(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\nlisteners: {ldap: {enabled: true}}\n"))
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if instance, err := StartFromApp(ctx, nil, cfg, BootstrapOptions{}); instance != nil || !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) {
		t.Fatal("legacy domain accepted optional Linux policy", err)
	}
	if infrastructure, err := StartInfrastructureWithForwarders(nil, cfg, BootstrapOptions{}, InfrastructureForwarders{}); infrastructure != nil || !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) {
		t.Fatal("legacy listeners accepted optional Linux policy", err)
	}
	if instance, err := StartGenerationFromApp(ctx, nil, cfg, BootstrapOptions{}, nil); instance != nil || !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) {
		t.Fatal("legacy generation accepted optional Linux policy", err)
	}
}
