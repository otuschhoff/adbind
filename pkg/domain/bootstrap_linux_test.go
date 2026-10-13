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
		cfg, err := config.ParseOfflineConfigPlan([]byte(fields))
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

func TestOptionalLinuxPolicyCannotStartLegacyInfrastructure(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan([]byte("domain: {dns_domain: example.test}\nlisteners: {ldap: {enabled: true}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if instance, err := StartFromApp(ctx, cfg, BootstrapOptions{}); instance != nil || !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) {
		t.Fatal("legacy domain accepted optional Linux policy", err)
	}
	if infrastructure, err := StartInfrastructureWithForwarders(cfg, BootstrapOptions{}, InfrastructureForwarders{}); infrastructure != nil || !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) {
		t.Fatal("legacy listeners accepted optional Linux policy", err)
	}
	if instance, err := StartGenerationFromApp(ctx, cfg, BootstrapOptions{}, nil); instance != nil || !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) {
		t.Fatal("legacy generation accepted optional Linux policy", err)
	}
}
