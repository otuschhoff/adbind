//go:build linux

package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

func accessPlan(access string) string {
	return "domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nidentity_queries:\n  access: " + access + "\n"
}

func TestQueryAccessDefaultsAndIndependentExplicitPermissions(t *testing.T) {
	for _, access := range []string{"{}", "{ssh: {}, sudo: {}, infopipe: {}}", "{ssh: {allowed_uids: []}}"} {
		cfg, err := ParseOfflineConfigPlan(nil, []byte(accessPlan(access)))
		if err != nil {
			t.Fatal(err)
		}
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil {
			t.Fatal(err)
		}
		for _, family := range []queryaccess.Family{queryaccess.SSH, queryaccess.Sudo, queryaccess.InfoPipe} {
			policy, err := settings.QueryAccess.Policy(family)
			if err != nil {
				t.Fatal(err)
			}
			for _, uid := range []uint32{0, 1001} {
				if err := policy.AuthorizeUID(uid); err == nil {
					t.Fatal("missing/empty policy implicitly allowed caller", family, uid)
				}
			}
		}
		if cfg.ReadOnlyQueriesEnabled() || len(settings.IdentityQueries) != 0 {
			t.Fatal("access declaration enabled a provider/listener")
		}
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte(accessPlan("{ssh: {allowed_uids: [1001]}, sudo: {allowed_uids: [0]}, infopipe: {allowed_uids: [1002, 4294967294]}}")))
	if err != nil {
		t.Fatal(err)
	}
	access, err := cfg.EffectiveQueryAccess()
	if err != nil {
		t.Fatal(err)
	}
	for family, allowed := range map[queryaccess.Family][]uint32{queryaccess.SSH: {1001}, queryaccess.Sudo: {0}, queryaccess.InfoPipe: {1002, queryaccess.MaxUID}} {
		policy, err := access.Policy(family)
		if err != nil {
			t.Fatal(err)
		}
		for _, uid := range []uint32{0, 1001, 1002, queryaccess.MaxUID} {
			want := false
			for _, candidate := range allowed {
				want = want || uid == candidate
			}
			if err := policy.AuthorizeUID(uid); (err == nil) != want {
				t.Fatal("per-family access leaked", family, uid, err)
			}
		}
	}
	if _, err := access.Policy(queryaccess.NSS); err == nil {
		t.Fatal("sensitive access used as public NSS policy")
	}
}

func TestQueryAccessRejectsUnsafeYAMLAndProgrammaticPolicies(t *testing.T) {
	for name, access := range map[string]string{
		"null-access": "null", "list-access": "[]", "null-family": "{ssh: null}",
		"list-family": "{ssh: []}", "null-list": "{ssh: {allowed_uids: null}}",
		"scalar-list": "{ssh: {allowed_uids: 0}}", "map-list": "{ssh: {allowed_uids: {root: 0}}}",
		"quoted": "{ssh: {allowed_uids: ['0']}}", "float": "{ssh: {allowed_uids: [1.0]}}",
		"bool": "{ssh: {allowed_uids: [false]}}", "negative": "{ssh: {allowed_uids: [-1]}}",
		"sentinel": "{ssh: {allowed_uids: [4294967295]}}", "overflow": "{ssh: {allowed_uids: [4294967296]}}",
		"duplicate": "{ssh: {allowed_uids: [1, 1]}}", "wildcard": "{ssh: {allowed_uids: ['*']}}",
		"unknown-family": "{pam: {allowed_uids: [0]}}", "public-policy": "{nss: {allowed_uids: [0]}}",
		"unknown-field": "{ssh: {allow_root: true}}", "null-item": "{ssh: {allowed_uids: [null]}}",
		"alias": "{ssh: &ssh {allowed_uids: [0]}, sudo: *ssh}",
		"merge": "{ssh: {<<: {allowed_uids: [0]}}}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseOfflineConfigPlan(nil, []byte(accessPlan(access))); err == nil {
				t.Fatal("unsafe caller access accepted", access)
			}
		})
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte(accessPlan("{}")))
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []queryaccess.Family{queryaccess.SSH, queryaccess.Sudo, queryaccess.InfoPipe} {
		t.Run(string(family), func(t *testing.T) {
			next := snapshotForTest(t, cfg)
			var target *QueryFamilyAccessConfig
			switch family {
			case queryaccess.SSH:
				target = &next.IdentityQueries.Access.SSH
			case queryaccess.Sudo:
				target = &next.IdentityQueries.Access.Sudo
			case queryaccess.InfoPipe:
				target = &next.IdentityQueries.Access.InfoPipe
			case queryaccess.Winbind, queryaccess.NSS, queryaccess.NSLCD, queryaccess.UserDB, queryaccess.Autofs:
				t.Fatalf("unexpected public query family %q", family)
			}
			for _, uids := range [][]uint32{{1, 1}, {queryaccess.MaxUID + 1}, make([]uint32, queryaccess.MaxAllowedUIDs+1)} {
				target.AllowedUIDs = uids
				if _, err := next.EffectiveQueryEndpoints(); err == nil {
					t.Fatal("programmatic invalid access reached endpoint plan")
				}
			}
		})
	}
	uids := make([]string, queryaccess.MaxAllowedUIDs+1)
	for index := range uids {
		uids[index] = fmt.Sprint(index)
	}
	for count, accepted := range map[int]bool{queryaccess.MaxAllowedUIDs: true, queryaccess.MaxAllowedUIDs + 1: false} {
		if _, err := ParseOfflineConfigPlan(nil, []byte(accessPlan("{ssh: {allowed_uids: ["+strings.Join(uids[:count], ",")+"]}}"))); (err == nil) != accepted {
			t.Fatal("incorrect allowlist capacity boundary", count, err)
		}
	}
}

func TestQueryAccessAbsentSectionDoesNotGrantRoot(t *testing.T) {
	cfg, err := ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\n"))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []queryaccess.Family{queryaccess.SSH, queryaccess.Sudo, queryaccess.InfoPipe} {
		policy, err := settings.QueryAccess.Policy(family)
		if err != nil {
			t.Fatal(err)
		}
		if err := policy.AuthorizeUID(0); err == nil {
			t.Fatal("absent identity_queries granted root", family)
		}
	}
}

func TestQueryAccessPlanningSnapshotAndRestartIsolation(t *testing.T) {
	cfg, err := ParseOfflineConfigPlan(nil, []byte(accessPlan("{ssh: {allowed_uids: [1001]}, sudo: {allowed_uids: [0]}, infopipe: {allowed_uids: [1002]}}")))
	if err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(settings)
	if err != nil || !strings.Contains(string(encoded), `"query_access":{"ssh":{"allowed_uids":[1001]},"sudo":{"allowed_uids":[0]},"infopipe":{"allowed_uids":[1002]}}`) {
		t.Fatal("offline plan omitted actual permissions", string(encoded), err)
	}
	after, err := json.Marshal(cfg)
	if err != nil || string(before) != string(after) {
		t.Fatal("access planning mutated configuration", err)
	}
	settings.QueryAccess.SSH.AllowedUIDs[0] = 3333
	settings.QueryAccess.Sudo.AllowedUIDs[0] = 3333
	settings.QueryAccess.InfoPipe.AllowedUIDs[0] = 3333
	if cfg.IdentityQueries.Access.SSH.AllowedUIDs[0] != 1001 || cfg.IdentityQueries.Access.Sudo.AllowedUIDs[0] != 0 ||
		cfg.IdentityQueries.Access.InfoPipe.AllowedUIDs[0] != 1002 {
		t.Fatal("effective permissions alias configuration")
	}
	for _, mutate := range []func(*QueryAccessConfig){
		func(a *QueryAccessConfig) { a.SSH.AllowedUIDs[0]++ },
		func(a *QueryAccessConfig) { a.Sudo.AllowedUIDs[0]++ },
		func(a *QueryAccessConfig) { a.InfoPipe.AllowedUIDs[0]++ },
		func(a *QueryAccessConfig) { a.SSH.AllowedUIDs = nil },
	} {
		next := snapshotForTest(t, cfg)
		mutate(&next.IdentityQueries.Access)
		if reflect.DeepEqual(cfg.IdentityQueries.Access, next.IdentityQueries.Access) {
			t.Fatal("snapshot aliased caller permissions")
		}
		if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
			t.Fatal("caller authorization changed without a restart", err)
		}
	}
}
