//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func infoPipePlan(policy string) string {
	return "domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nlisteners: {dns: {enabled: false}, kerberos: {enabled: false}}\nidentity_queries:\n  infopipe: " + policy + "\n"
}

func TestInfoPipeIndependentPolicyAndAdmission(t *testing.T) {
	for _, policy := range []string{"null", "[]", "{enabled: true}", "{profile: 123}", "{profile: guessed}", "{enabled: 'true'}", "{socket: /tmp/bus}", "{name: org.evil.Name}", "{limits: {max_connections: 1}}"} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(infoPipePlan(policy))); err == nil {
			t.Fatal("invalid InfoPipe source", policy)
		}
	}
	for _, n := range []int64{netutil.InfoPipeRequestBytes - 1, netutil.InfoPipeRequestBytes} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", n)+infoPipePlan("{enabled: true, profile: debian12-amd64}")))
		if (err == nil) != (n == netutil.InfoPipeRequestBytes) {
			t.Fatal(n, err)
		}
		if err != nil {
			continue
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil || settings.InfoPipe == nil || !cfg.ReadOnlyQueriesEnabled() || len(settings.IdentityQueries) != 0 || cfg.QueryDirectoryReadsEnabled() || cfg.WinbindEnabled() || cfg.AutomountSyncEnabled() {
			t.Fatal("InfoPipe activated unrelated owners", settings, err)
		}
		next := snapshotForTest(t, cfg)
		next.IdentityQueries.InfoPipe.Profile = "ubuntu2204-amd64"
		if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("InfoPipe hot reload", err)
		}
		cfg.IdentityQueries.InfoPipe.Enabled = false
		if cfg.ReadOnlyQueriesEnabled() {
			t.Fatal("disabled InfoPipe activated identity owner")
		}
	}
}
