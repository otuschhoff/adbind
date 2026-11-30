//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func certificatePlan(policy string) string {
	return strings.Replace(netgroupPlan("{}"), "  netgroups: {}", "  certificates: "+policy, 1)
}

const certificatePolicy = "{enabled: true, schema: ad-usercertificate-exact, base_dn: 'OU=CertificateUsers,DC=example,DC=test'}"

func TestCertificatesExplicitExactPolicyAndAdmission(t *testing.T) {
	for _, policy := range []string{
		"null", "[]", "{enabled: true}", "{schema: guessed}", "{schema: 123}", "{base_dn: 123}", "{enabled: 'true'}",
		"{base_dn: 'OU=Users,DC=child,DC=example,DC=test'}", "{subject_mapping: guessed}",
	} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(certificatePlan(policy))); err == nil {
			t.Fatal("invalid certificate policy", policy)
		}
	}
	reservation := netutil.FramedQueryConnectionBytes + netutil.FramedQueryCertificateWorkingBytes
	for _, n := range []int64{reservation - 1, reservation} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", n)+certificatePlan(certificatePolicy)))
		if (err == nil) != (n == reservation) {
			t.Fatal(n, err)
		}
		if err != nil {
			continue
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil || settings.QueryCertificates == nil || !settings.IdentityQueries[0].Certificates ||
			!cfg.QueryDirectoryReadsEnabled() || cfg.WinbindEnabled() || cfg.AutomountSyncEnabled() {
			t.Fatal(settings, err)
		}
		next := snapshotForTest(t, cfg)
		next.IdentityQueries.Certificates.Enabled = false
		if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("live certificate policy change", err)
		}
		cfg.IdentityQueries.Endpoints[0].Enabled = false
		if cfg.QueryDirectoryReadsEnabled() {
			t.Fatal("disabled endpoint activated certificate source")
		}
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte(certificatePlan("{}")))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil || settings.QueryCertificates != nil || settings.IdentityQueries[0].Certificates || cfg.QueryDirectoryReadsEnabled() {
		t.Fatal("default enabled certificate source", settings, err)
	}
}

func TestCertificatesAndSubIDsAddWorkingReservations(t *testing.T) {
	reservation := netutil.FramedQueryConnectionBytes + netutil.FramedQueryCertificateWorkingBytes + netutil.FramedQuerySubIDWorkingBytes
	plan := strings.Replace(certificatePlan(certificatePolicy), "  certificates:",
		"  subids: {enabled: true, schema: ipa-subid-ad, base_dn: 'OU=SubIDs,DC=example,DC=test'}\n  certificates:", 1)
	for _, limit := range []int64{reservation - 1, reservation} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", limit)+plan))
		if (err == nil) != (limit == reservation) {
			t.Fatal("NSS working sets not additive", limit, err)
		}
		if err == nil {
			endpoints, err := cfg.EffectiveQueryEndpoints()
			if err != nil || len(endpoints) != 1 || !endpoints[0].Certificates || !endpoints[0].SubIDs {
				t.Fatal(endpoints, err)
			}
		}
	}
}
