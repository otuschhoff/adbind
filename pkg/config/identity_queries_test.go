//go:build linux

package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestQueryEndpointPlanAdmissionReservationThresholds(t *testing.T) {
	for _, kind := range []string{"winbind", "sssd-nss", "nslcd"} {
		for _, enumeration := range []bool{false, true} {
			reservation := 2 << 20
			if enumeration {
				reservation = 4 << 20
			}
			for _, inherited := range []bool{false, true} {
				for _, budget := range []int{reservation - 1, reservation} {
					t.Run(fmt.Sprintf("%s/enum-%t/inherited-%t/bytes-%d", kind, enumeration, inherited, budget), func(t *testing.T) {
						global, limits := 8<<20, fmt.Sprintf(", limits: {max_bytes: %d}", budget)
						if inherited {
							global, limits = budget, ""
						}
						body := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\n"+
							"service_limits: {max_bytes: %d}\nidentity_queries:\n  enumeration: {enabled: %t}\n"+
							"  endpoints:\n    - {name: query, enabled: true, kind: %s, path: /run/adbind/query, profile: debian12-amd64%s}\n",
							global, enumeration, kind, limits)
						cfg, err := ParseOfflineConfigPlan(nil, []byte(body))
						if (err != nil) != (budget < reservation) {
							t.Fatal("plan disagrees with required adapter working-set reservation", err)
						}
						if err == nil {
							endpoints, err := cfg.EffectiveQueryEndpoints()
							if err != nil || len(endpoints) != 1 || endpoints[0].Enumeration != enumeration {
								t.Fatal("effective plan lost enumeration policy", endpoints, err)
							}
						}
					})
				}
			}
		}
	}
}

func TestNativeQueryPolicyRequiresExactQualifiedTuple(t *testing.T) {
	for _, profile := range protocol.NativeWinbindProfiles() {
		body := fmt.Sprintf("domain: {dns_domain: example.test, netbios_name: EXAMPLE}\nwinbind: {enabled: false}\n"+
			"ldap: {home_dir_base_path: /native-home}\n"+
			"identity_queries:\n  endpoints:\n    - {name: native, enabled: true, kind: winbind, path: /run/adbind/native, profile: %s}\n", profile.ID())
		cfg, err := ParseOfflineConfigPlan(nil, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		endpoints, err := cfg.EffectiveQueryEndpoints()
		if err != nil || len(endpoints) != 1 || !cfg.NativeWinbindEnabled() || cfg.WinbindEnabled() || cfg.LDAP.HomeDirBase != "/native-home" ||
			endpoints[0].CodecAvailable != (runtime.GOARCH == "amd64") {
			t.Fatal("exact frozen native tuple not selected honestly", endpoints, err)
		}
		missingOwner := snapshotForTest(t, cfg)
		missingOwner.Kerberos = nil
		if validationErr := missingOwner.Validate(); validationErr == nil || !strings.Contains(validationErr.Error(), "provisioned keytab") {
			t.Fatal("native runtime accepted an absent machine generation owner", validationErr)
		}
		cfg.IdentityQueries.Endpoints[0].Profile = "interface-32-auto"
		endpoints, err = cfg.EffectiveQueryEndpoints()
		if err != nil || endpoints[0].CodecAvailable || !strings.Contains(endpoints[0].RuntimeGate, "exact frozen") {
			t.Fatal("guessed profile became supported", endpoints, err)
		}
		cfg.IdentityQueries.Endpoints[0].Enabled = false
		if cfg.NativeWinbindEnabled() {
			t.Fatal("disabled native plan requires an identity owner")
		}
	}
}

func queryPolicy(fields string) string {
	return "domain: {dns_domain: example.test}\nidentity_queries:\n  endpoints:\n    - name: sss-nss\n      kind: sssd-nss\n      path: /run/adbind/query/sss-nss\n      profile: sssd-test-profile\n" + fields
}

func TestQueryEndpointPolicyLegacyTranslationAndDisabledDefaults(t *testing.T) {
	legacy := linuxPlan(t, "")
	before, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := legacy.EffectiveLinuxSettings()
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(legacy)
	if string(before) != string(after) || len(settings.IdentityQueries) != 1 {
		t.Fatal("legacy translation mutates configuration or duplicates listener")
	}
	endpoint := settings.IdentityQueries[0]
	if !endpoint.Legacy || !endpoint.Enabled || !endpoint.CodecAvailable || endpoint.Path != legacy.SocketPath ||
		endpoint.Profile != LegacyQueryProfile || endpoint.Mode != "0666" || endpoint.RuntimeGate != "" {
		t.Fatal("legacy behavior was not preserved", endpoint)
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte(queryPolicy("      uid: 123\n      gid: 456\n      limits: {max_workers: 2, io_timeout: 1s}\n")))
	if err != nil {
		t.Fatal(err)
	}
	endpoints, err := cfg.EffectiveQueryEndpoints()
	if err != nil || len(endpoints) != 2 {
		t.Fatal(endpoints, err)
	}
	staged := endpoints[1]
	if staged.Enabled || staged.Legacy || staged.CodecAvailable || !strings.Contains(staged.RuntimeGate, "exact frozen") ||
		staged.Limits.MaxWorkers != 2 || staged.Limits.IOTimeout != time.Second || staged.Limits.MaxBytes != cfg.ServiceLimits.WithDefaults().MaxBytes {
		t.Fatal("staged endpoint has unsafe defaults", staged)
	}
	*staged.UID = 999
	if *cfg.IdentityQueries.Endpoints[0].UID != 123 {
		t.Fatal("effective policy aliases configuration")
	}
	snapshot := snapshotForTest(t, cfg)
	snapshot.IdentityQueries.Endpoints[0].Path += "-changed"
	*snapshot.IdentityQueries.Endpoints[0].GID = 999
	if cfg.IdentityQueries.Endpoints[0].Path == snapshot.IdentityQueries.Endpoints[0].Path ||
		*cfg.IdentityQueries.Endpoints[0].GID != 456 {
		t.Fatal("snapshot aliases endpoint topology/ownership")
	}
}

func TestQueryEndpointPolicyRejectsAmbiguousOrUnsafeDefinitions(t *testing.T) {
	base := queryPolicy("")
	for name, body := range map[string]string{
		"legacy-collision":     strings.Replace(base, "/run/adbind/query/sss-nss", "/run/samba/winbindd/pipe", 1),
		"duplicate":            base + "    - {name: other, kind: winbind, path: /run/adbind/query/sss-nss, profile: native-test}\n",
		"relative":             strings.Replace(base, "/run/adbind/query/sss-nss", "relative", 1),
		"unclean":              strings.Replace(base, "/run/adbind/query/sss-nss", "/run/adbind/../query/sss-nss", 1),
		"long":                 strings.Replace(base, "/run/adbind/query/sss-nss", "/"+strings.Repeat("a", 107), 1),
		"private-kind":         strings.Replace(base, "kind: sssd-nss", "kind: sssd-pam", 1),
		"reserved-name":        strings.Replace(base, "name: sss-nss", "name: "+LegacyQueryEndpoint, 1),
		"reserved-profile":     strings.Replace(base, "profile: sssd-test-profile", "profile: "+LegacyQueryProfile, 1),
		"missing-profile":      strings.Replace(base, "      profile: sssd-test-profile\n", "", 1),
		"unsafe-name":          strings.Replace(base, "name: sss-nss", "name: '../private'", 1),
		"mode-executable":      base + "      mode: '0777'\n",
		"mode-special":         base + "      mode: '4666'\n",
		"mode-unquoted":        base + "      mode: 0666\n",
		"mode-no-owner-write":  base + "      mode: '0400'\n",
		"negative-owner":       base + "      uid: -1\n",
		"owner-overflow":       base + "      gid: 2147483648\n",
		"limit-negative":       base + "      limits: {max_workers: -1}\n",
		"limit-over-global":    base + "      limits: {max_workers: 65}\n",
		"duration-over-global": base + "      limits: {request_timeout: 6s}\n",
		"invalid-activation":   base + "      activation_name: a:b\n",
		"reserved-activation":  base + "      activation_name: " + LegacyQueryEndpoint + "\n",
		"null":                 "domain: {dns_domain: example.test}\nidentity_queries: null\n",
		"empty-list-as-map":    "domain: {dns_domain: example.test}\nidentity_queries: {endpoints: {}}\n",
		"quoted-enabled":       base + "      enabled: 'false'\n",
		"unknown-field":        base + "      take_over: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			if cfg, err := ParseOfflineConfigPlan(nil, []byte(body)); err == nil {
				t.Fatal("unsafe/ambiguous policy accepted", cfg.IdentityQueries)
			}
		})
	}
	body := "domain: {dns_domain: example.test}\nidentity_queries:\n  endpoints:\n"
	for index := range MaxQueryEndpoints + 1 {
		body += fmt.Sprintf("    - {name: query-%d, kind: winbind, profile: native-test, path: /run/adbind/query/%d}\n", index, index)
	}
	if _, err := ParseOfflineConfigPlan(nil, []byte(body)); err == nil {
		t.Fatal("unbounded endpoint count")
	}
}

func TestQueryEndpointPolicyRequiresRestartForEveryEndpointSurface(t *testing.T) {
	current, err := ParseOfflineConfigPlan(nil, []byte(queryPolicy("      uid: 123\n      gid: 456\n")))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*QueryEndpointConfig){
		"name":       func(e *QueryEndpointConfig) { e.Name = "other" },
		"path":       func(e *QueryEndpointConfig) { e.Path += "-other" },
		"kind":       func(e *QueryEndpointConfig) { e.Kind = "winbind" },
		"profile":    func(e *QueryEndpointConfig) { e.Profile = "other" },
		"enabled":    func(e *QueryEndpointConfig) { e.Enabled = true },
		"mode":       func(e *QueryEndpointConfig) { e.Mode = "0600" },
		"uid":        func(e *QueryEndpointConfig) { *e.UID = 234 },
		"gid":        func(e *QueryEndpointConfig) { *e.GID = 567 },
		"activation": func(e *QueryEndpointConfig) { e.ActivationName = "sss-nss" },
		"limit":      func(e *QueryEndpointConfig) { e.Limits.MaxWorkers = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			next := snapshotForTest(t, current)
			mutate(&next.IdentityQueries.Endpoints[0])
			if reflect.DeepEqual(current.IdentityQueries, next.IdentityQueries) {
				t.Fatal("fixture did not change policy")
			}
			if err := current.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart required") {
				t.Fatal("endpoint change reached live generations", err)
			}
		})
	}
	next := snapshotForTest(t, current)
	next.IdentityQueries = nil
	if err := current.ValidateReload(next); err == nil {
		t.Fatal("section removal did not require restart")
	}
}
