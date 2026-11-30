//go:build linux

package config

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestSSSDQueryPolicyRequiresExactQualifiedTuple(t *testing.T) {
	for _, profile := range protocol.SSSDProfiles() {
		body := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nldap: {home_dir_base_path: /sss-home}\n"+
			"identity_queries:\n  endpoints:\n    - {name: sss, enabled: true, kind: sssd-nss, path: /run/adbind/sss, profile: %s}\n", profile.ID())
		cfg, err := ParseOfflineConfigPlan(nil, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		endpoints, err := cfg.EffectiveQueryEndpoints()
		if err != nil || len(endpoints) != 1 || !cfg.ReadOnlyQueriesEnabled() || !cfg.SSSDNSSEnabled() ||
			cfg.NativeWinbindEnabled() || cfg.WinbindEnabled() || cfg.LDAP.HomeDirBase != "/sss-home" ||
			endpoints[0].CodecAvailable != (runtime.GOARCH == "amd64") {
			t.Fatal("SSSD-only exact profile/defaults are inconsistent", endpoints, err)
		}
		missing := snapshotForTest(t, cfg)
		missing.Kerberos = nil
		if validationErr := missing.Validate(); validationErr == nil || !strings.Contains(validationErr.Error(), "provisioned keytab") {
			t.Fatal("SSSD accepted absent generation owner", validationErr)
		}
		cfg.IdentityQueries.Endpoints[0].Profile = "sssd-auto"
		endpoints, err = cfg.EffectiveQueryEndpoints()
		if err != nil || endpoints[0].CodecAvailable || !strings.Contains(endpoints[0].RuntimeGate, "exact frozen") {
			t.Fatal("unqualified SSSD tuple became available", endpoints, err)
		}
		cfg.IdentityQueries.Endpoints[0].Enabled = false
		if cfg.ReadOnlyQueriesEnabled() || cfg.SSSDNSSEnabled() {
			t.Fatal("disabled endpoint requires generation")
		}
	}
}
