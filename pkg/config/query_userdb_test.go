//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func userDBPlan(profile, extra string) string {
	return "domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nidentity_queries:\n" +
		"  endpoints:\n    - {name: directory, enabled: true, kind: userdb, path: /run/systemd/userdb/io.adbind.UserDatabase, profile: " +
		profile + extra + "}\n"
}

func TestUserDBProfilesNamespaceAdmissionAndReadOnlyActivation(t *testing.T) {
	for _, profile := range protocol.UserDBProfiles() {
		for _, enumeration := range []bool{false, true} {
			for _, budget := range []int64{netutil.UserDBConnectionBytes - 1, netutil.UserDBConnectionBytes} {
				body := userDBPlan(profile.ID(), "")
				body = strings.Replace(body, "  endpoints:", fmt.Sprintf("  enumeration: {enabled: %t}\n  endpoints:", enumeration), 1)
				cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", budget)+body))
				if (err == nil) != (budget == netutil.UserDBConnectionBytes) {
					t.Fatal(profile.ID(), budget, err)
				}
				if err != nil {
					continue
				}
				endpoints, err := cfg.EffectiveQueryEndpoints()
				if err != nil || len(endpoints) != 1 || !endpoints[0].CodecAvailable ||
					endpoints[0].Service != protocol.UserDBService || endpoints[0].Enumeration != enumeration ||
					!cfg.UserDBEnabled() || !cfg.ReadOnlyQueriesEnabled() || cfg.WinbindEnabled() || cfg.QueryDirectoryReadsEnabled() {
					t.Fatal("userdb policy crossed a source/legacy boundary", endpoints, err)
				}
				cfg.IdentityQueries.Endpoints[0].Enabled = false
				if cfg.UserDBEnabled() || cfg.ReadOnlyQueriesEnabled() {
					t.Fatal("staged userdb endpoint activated a provider")
				}
			}
		}
	}
	for _, body := range []string{
		userDBPlan("fedora44-amd64", ", service: io.systemd.Multiplexer"),
		userDBPlan("fedora44-amd64", ", service: io.adbind.Other"),
		strings.Replace(userDBPlan("fedora44-amd64", ""), "io.adbind.UserDatabase", "io.systemd.NameServiceSwitch", 1),
		strings.Replace(userDBPlan("fedora44-amd64", ""), "kind: userdb", "kind: userdb-privileged", 1),
		strings.Replace(userDBPlan("fedora44-amd64", ", service: io.adbind.UserDatabase"), "kind: userdb", "kind: sssd-nss", 1),
	} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(body)); err == nil {
			t.Fatal("unowned/private/mismatched service namespace accepted", body)
		}
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte(userDBPlan("unknown", "")))
	if err != nil {
		t.Fatal(err)
	}
	endpoints, err := cfg.EffectiveQueryEndpoints()
	if err != nil || endpoints[0].CodecAvailable || !strings.Contains(endpoints[0].RuntimeGate, "exact frozen") {
		t.Fatal("unqualified profile executable", endpoints, err)
	}
	body := strings.ReplaceAll(userDBPlan("fedora44-amd64", ", service: io.adbind.Other"), "/io.adbind.UserDatabase", "/io.adbind.Other")
	if _, err := ParseOfflineConfigPlan(nil, []byte(body)); err != nil {
		t.Fatal("explicit owned provider namespace rejected", err)
	}
}
