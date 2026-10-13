//go:build linux

package domain

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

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
