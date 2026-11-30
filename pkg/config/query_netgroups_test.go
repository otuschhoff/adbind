//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func netgroupPlan(policy string) string {
	return "domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nidentity_queries:\n  netgroups: " + policy +
		"\n  endpoints:\n    - {name: sss, kind: sssd-nss, enabled: true, profile: debian12-amd64, path: /run/adbind/sss}\n"
}

func TestNetgroupPolicyIsExplicitAndSeparateFromIdentityEnumeration(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(netgroupPlan(fmt.Sprintf("{enabled: %t, schema: rfc2307, base_dn: 'OU=Netgroups,DC=example,DC=test'}", enabled))))
		if err != nil {
			t.Fatal(err)
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil || settings.Netgroups.Enabled != enabled || settings.IdentityQueries[0].Netgroups != enabled ||
			settings.IdentityQueries[0].Enumeration || cfg.QueryNetgroupsEnabled() != enabled {
			t.Fatal("effective provider flags changed independently opted-in identity enumeration", settings, err)
		}
		next := snapshotForTest(t, cfg)
		next.IdentityQueries.Netgroups.BaseDN = "OU=Other,DC=example,DC=test"
		if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("provider source changed in a live generation", err)
		}
		cfg.IdentityQueries.Endpoints[0].Enabled = false
		if cfg.QueryNetgroupsEnabled() {
			t.Fatal("disabled endpoint created a machine-read pool")
		}
	}
}

func TestNetgroupPolicyRejectsUnspecifiedUnsafeOrUnboundedSource(t *testing.T) {
	for _, policy := range []string{
		"null", "[]", "{enabled: 'true'}", "{enabled: true}", "{enabled: true, schema: rfc2307}",
		"{enabled: true, base_dn: 'OU=Netgroups,DC=example,DC=test'}",
		"{schema: guessed}", "{schema: 2307}", "{base_dn: 1234}", "{base_dn: 'OU=Netgroups,DC=other,DC=test'}",
		"{base_dn: broken}", "{base_dn: ''}", "{schema: rfc2307, attribute: memberOf}",
		"{enabled: true, schema: rfc2307, base_dn: 'OU=Netgroups,DC=child,DC=example,DC=test'}",
	} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(netgroupPlan(policy))); err == nil {
			t.Fatal("unsafe netgroup source accepted", policy)
		}
	}
	policy := "{enabled: true, schema: rfc2307, base_dn: 'OU=Netgroups,DC=example,DC=test'}"
	for _, budget := range []int64{netutil.FramedQueryEnumerationConnectionBytes - 1, netutil.FramedQueryEnumerationConnectionBytes} {
		body := strings.Replace(netgroupPlan(policy), "domain:", fmt.Sprintf("service_limits: {max_bytes: %d}\ndomain:", budget), 1)
		if _, err := ParseOfflineConfigPlan(nil, []byte(body)); (err == nil) != (budget == netutil.FramedQueryEnumerationConnectionBytes) {
			t.Fatal("netgroup planning reservation disagrees with adapter", budget, err)
		}
	}
	combined := netutil.FramedQueryEnumerationConnectionBytes + netutil.FramedQueryNetgroupWorkingBytes
	for _, budget := range []int64{combined - 1, combined} {
		body := strings.Replace(netgroupPlan(policy), "  netgroups:", "  enumeration: {enabled: true}\n  netgroups:", 1)
		body = strings.Replace(body, "domain:", fmt.Sprintf("service_limits: {max_bytes: %d}\ndomain:", budget), 1)
		if _, err := ParseOfflineConfigPlan(nil, []byte(body)); (err == nil) != (budget == combined) {
			t.Fatal("live identity cursors and netgroup working sets were not reserved independently", budget, err)
		}
	}
	body := strings.Replace(netgroupPlan(policy), "kind: sssd-nss", "kind: winbind", 1)
	body = strings.Replace(body, "domain:", "service_limits: {max_bytes: 2097152}\ndomain:", 1)
	cfg, err := ParseOfflineConfigPlan(nil, []byte(body))
	if err != nil {
		t.Fatal("native identity listener incorrectly reserved SSSD-only netgroups", err)
	}
	settings, err := cfg.EffectiveQueryEndpoints()
	if err != nil || settings[0].Netgroups || cfg.QueryNetgroupsEnabled() {
		t.Fatal("native endpoint gained SSSD capabilities", settings, err)
	}
}
