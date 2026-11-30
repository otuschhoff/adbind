//go:build linux

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestNSLCDExactProfileAndCombinedSourceReservation(t *testing.T) {
	for _, profile := range protocol.NSLCDProfiles() {
		body := strings.Replace(netgroupPlan("{}"), "kind: sssd-nss", "kind: nslcd", 1)
		body = strings.Replace(body, "profile: debian12-amd64", "profile: "+profile.ID(), 1)
		cfg, err := ParseOfflineConfigPlan(nil, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		endpoints, err := cfg.EffectiveQueryEndpoints()
		if err != nil || len(endpoints) != 1 || !endpoints[0].CodecAvailable || !cfg.NSLCDEnabled() {
			t.Fatal(endpoints, err)
		}
		cfg.IdentityQueries.Endpoints[0].Profile = "unqualified"
		endpoints, err = cfg.EffectiveQueryEndpoints()
		if err != nil || endpoints[0].CodecAvailable || !strings.Contains(endpoints[0].RuntimeGate, "exact frozen") {
			t.Fatal("unqualified nslcd profile became executable", endpoints, err)
		}
	}
	body := strings.Replace(netgroupPlan("{enabled: true, schema: rfc2307, base_dn: 'OU=NG,DC=example,DC=test'}"), "kind: sssd-nss", "kind: nslcd", 1)
	body = strings.Replace(body, "  endpoints:", "  enumeration: {enabled: true}\n"+
		"  services: {enabled: true, schema: rfc2307-ad, base_dn: 'OU=DB,DC=example,DC=test'}\n"+
		"  hosts: {enabled: true, schema: rfc2307-ad, base_dn: 'OU=DB,DC=example,DC=test'}\n"+
		"  networks: {enabled: true, schema: rfc2307-ad, base_dn: 'OU=DB,DC=example,DC=test'}\n  endpoints:", 1)
	reservation := netutil.FramedQueryEnumerationConnectionBytes + netutil.FramedQueryNetgroupWorkingBytes + 3*netutil.FramedQueryDatabaseWorkingBytes
	for _, budget := range []int64{reservation - 1, reservation} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(fmt.Sprintf("service_limits: {max_bytes: %d}\n", budget)+body))
		if (err == nil) != (budget == reservation) {
			t.Fatal("combined nslcd policy reservation mismatch", budget, err)
		}
		if err == nil {
			endpoints, err := cfg.EffectiveQueryEndpoints()
			if err != nil || !endpoints[0].Enumeration || !endpoints[0].Netgroups || !endpoints[0].Services || !endpoints[0].Hosts || !endpoints[0].Networks ||
				endpoints[0].SubIDs || endpoints[0].Certificates || endpoints[0].Automount || endpoints[0].Sudo || endpoints[0].SSHUsers {
				t.Fatal("nslcd source flags crossed family boundaries", endpoints, err)
			}
		}
	}
	for _, kind := range []string{"nscd", "nslcd-pam", "nslcd-shadow"} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(strings.Replace(body, "kind: nslcd", "kind: "+kind, 1))); err == nil {
			t.Fatal("deferred/private kind accepted", kind)
		}
	}
}

func TestNSLCDSourceActivationIsIndependentAndQueryOnly(t *testing.T) {
	for _, source := range []string{"netgroups", "services", "hosts", "networks", "subids", "certificates", "ssh", "sudo", "automount"} {
		t.Run(source, func(t *testing.T) {
			cfg := linuxPlan(t, "")
			cfg.IdentityQueries = &IdentityQueriesConfig{
				Endpoints: []QueryEndpointConfig{{Name: "directory", Kind: "nslcd"}},
			}
			policy := QueryDatabaseConfig{Enabled: true}
			switch source {
			case "netgroups":
				cfg.IdentityQueries.Netgroups = policy
			case "services":
				cfg.IdentityQueries.Services = policy
			case "hosts":
				cfg.IdentityQueries.Hosts = policy
			case "networks":
				cfg.IdentityQueries.Networks = policy
			case "subids":
				cfg.IdentityQueries.SubIDs = policy
			case "certificates":
				cfg.IdentityQueries.Certificates = policy
			case "ssh":
				cfg.IdentityQueries.SSH.Users = policy
			case "sudo":
				cfg.IdentityQueries.Sudo = policy
			case "automount":
				cfg.IdentityQueries.Automount.Enabled = true
			}
			if cfg.ReadOnlyQueriesEnabled() || cfg.QueryDirectoryReadsEnabled() || cfg.QueryNetgroupsEnabled() {
				t.Fatal("staged nslcd endpoint activated a source")
			}
			cfg.IdentityQueries.Endpoints[0].Enabled = true
			wantSource := source == "netgroups" || source == "services" || source == "hosts" || source == "networks"
			if !cfg.NSLCDEnabled() || !cfg.ReadOnlyQueriesEnabled() || cfg.QueryDirectoryReadsEnabled() != wantSource ||
				cfg.QueryNetgroupsEnabled() != (source == "netgroups") {
				t.Fatal("nslcd source activation crossed its public database boundary")
			}
			cfg.IdentityQueries.Endpoints[0].Enabled = false
			if cfg.NSLCDEnabled() || cfg.QueryDirectoryReadsEnabled() {
				t.Fatal("disabling nslcd left its source active")
			}
		})
	}
}
