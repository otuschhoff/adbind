package config

import (
	"encoding/json"
	"math"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

func TestCacheLimitsWatchedDNSerialization(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		key       string
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{
		{"yaml", "max_watched_dns: 23\n", "max_watched_dns", yaml.Marshal, yaml.Unmarshal},
		{"json", `{"MaxWatchedDNs":23}`, "MaxWatchedDNs", json.Marshal, json.Unmarshal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var limits CacheLimitsConfig
			if err := tt.unmarshal([]byte(tt.input), &limits); err != nil || limits.WatchedDNLimit != 23 {
				t.Fatalf("decode legacy key: limit %d, error %v", limits.WatchedDNLimit, err)
			}
			encoded, err := tt.marshal(limits)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]int
			if err := tt.unmarshal(encoded, &fields); err != nil || fields[tt.key] != 23 {
				t.Fatalf("encode legacy key %q: fields %v, error %v", tt.key, fields, err)
			}
		})
	}
}

func TestCacheLimitsCrossOwnerDefaultsAndBoundaries(t *testing.T) {
	profile := LinuxWinbindProfile
	if runtime.GOOS == "windows" {
		profile = WindowsProxyProfile
	}
	cfg, err := ParseOfflineConfigPlan(nil, []byte("runtime: {profile: "+profile+"}\ndomain: {dns_domain: example.test}\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := CacheLimitsConfig{
		DNSMaxEntries: 4096, DNSMaxBytes: 16 << 20,
		LDAPMaxEntries: 10000, LDAPMaxBytes: 64 << 20, LDAPMaxRecordBytes: 1 << 20,
		LDAPTTLSeconds: 300, WatchedDNLimit: 4096,
	}
	if cfg.CacheLimits != want {
		t.Fatalf("effective configuration defaults changed: %+v", cfg.CacheLimits)
	}
	if got := (CacheLimitsConfig{}).withDefaults(); got != want {
		t.Fatalf("direct/defaulted configuration differs: %+v", got)
	}
	runtimeDefaults, err := ldapcache.NormalizePolicy(ldapcache.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	limits := cfg.CacheLimits
	if effective := (ldapcache.Policy{
		TTL: time.Duration(limits.LDAPTTLSeconds) * time.Second, MaxEntries: limits.LDAPMaxEntries,
		MaxBytes: limits.LDAPMaxBytes, MaxRecordBytes: limits.LDAPMaxRecordBytes,
	}); effective != runtimeDefaults {
		t.Fatalf("configuration/runtime defaults differ: %+v %+v", effective, runtimeDefaults)
	}
	for _, limits := range []CacheLimitsConfig{{}, cfg.CacheLimits} {
		policy, err := limits.LDAPPolicy()
		if err != nil || policy != runtimeDefaults {
			t.Fatalf("shared runtime conversion differs: %+v -> %+v %v", limits, policy, err)
		}
	}
	for _, limits := range []CacheLimitsConfig{
		{},
		{DNSMaxEntries: 1, DNSMaxBytes: 4096, LDAPMaxEntries: 1, LDAPMaxBytes: 4096, LDAPMaxRecordBytes: 1024, LDAPTTLSeconds: 1, WatchedDNLimit: 1},
		{DNSMaxEntries: 1000000, DNSMaxBytes: 1 << 30, LDAPMaxEntries: 1000000, LDAPMaxBytes: 1 << 30, LDAPMaxRecordBytes: 1 << 30, LDAPTTLSeconds: 86400, WatchedDNLimit: 100000},
	} {
		cfg.CacheLimits = limits
		if err := cfg.ValidatePlan(); err != nil {
			t.Fatalf("valid configured bounds rejected: %+v %v", limits, err)
		}
		policy, err := limits.LDAPPolicy()
		if err != nil {
			t.Fatal(err)
		}
		effective := limits.withDefaults()
		if policy.TTL/time.Second != time.Duration(effective.LDAPTTLSeconds) ||
			policy.MaxEntries != effective.LDAPMaxEntries || policy.MaxBytes != effective.LDAPMaxBytes ||
			policy.MaxRecordBytes != effective.LDAPMaxRecordBytes {
			t.Fatalf("configured bounds changed during conversion: %+v -> %+v", effective, policy)
		}
	}
	for _, limits := range []CacheLimitsConfig{
		{DNSMaxEntries: -1},
		{DNSMaxBytes: -1},
		{LDAPMaxEntries: -1},
		{LDAPMaxBytes: -1},
		{LDAPMaxRecordBytes: -1},
		{LDAPTTLSeconds: -1},
		{WatchedDNLimit: -1},
		{DNSMaxEntries: 1000001},
		{DNSMaxBytes: 1<<30 + 1},
		{LDAPMaxEntries: 1000001},
		{LDAPMaxBytes: 1<<30 + 1},
		{LDAPTTLSeconds: 86401},
		{WatchedDNLimit: 100001},
		{DNSMaxBytes: 4095},
		{LDAPMaxBytes: 4095, LDAPMaxRecordBytes: 1024},
		{LDAPMaxRecordBytes: 1023},
		{LDAPMaxBytes: 4096},
		{LDAPMaxBytes: 4096, LDAPMaxRecordBytes: 4097},
		{LDAPTTLSeconds: math.MaxInt},
		{LDAPTTLSeconds: math.MinInt},
		{LDAPMaxBytes: math.MaxInt},
		{LDAPMaxRecordBytes: math.MaxInt},
	} {
		cfg.CacheLimits = limits
		if err := cfg.ValidatePlan(); err == nil || !strings.Contains(err.Error(), "cache_limits") {
			t.Fatalf("invalid configured bounds accepted/lost attribution: %+v %v", limits, err)
		}
		if policy, err := limits.LDAPPolicy(); err == nil || policy != (ldapcache.Policy{}) || !strings.Contains(err.Error(), "cache_limits") {
			t.Fatalf("invalid conversion returned success-shaped policy: %+v -> %+v %v", limits, policy, err)
		}
	}
}

func TestCacheLimitsPartialDefaultsPreserveExplicitValues(t *testing.T) {
	for _, limits := range []CacheLimitsConfig{
		{DNSMaxEntries: 7},
		{DNSMaxBytes: 8192},
		{LDAPMaxEntries: 13},
		{LDAPMaxBytes: 2 << 20},
		{LDAPMaxRecordBytes: 2048},
		{LDAPTTLSeconds: 19},
		{WatchedDNLimit: 23},
	} {
		defaulted := limits.withDefaults()
		if defaulted != defaulted.withDefaults() {
			t.Fatal("defaulting is not idempotent")
		}
		for _, field := range []struct{ before, after int }{
			{limits.DNSMaxEntries, defaulted.DNSMaxEntries},
			{limits.DNSMaxBytes, defaulted.DNSMaxBytes},
			{limits.LDAPMaxEntries, defaulted.LDAPMaxEntries},
			{limits.LDAPMaxBytes, defaulted.LDAPMaxBytes},
			{limits.LDAPMaxRecordBytes, defaulted.LDAPMaxRecordBytes},
			{limits.LDAPTTLSeconds, defaulted.LDAPTTLSeconds},
			{limits.WatchedDNLimit, defaulted.WatchedDNLimit},
		} {
			if field.before != 0 && field.before != field.after {
				t.Fatalf("explicit cache limit overwritten: %+v -> %+v", limits, defaulted)
			}
		}
		policy, err := limits.LDAPPolicy()
		full, fullErr := defaulted.LDAPPolicy()
		if err != nil || fullErr != nil || policy != full {
			t.Fatalf("partial/full policy conversion differs: %+v %+v %v %v", policy, full, err, fullErr)
		}
	}
	for _, value := range []string{"9223372036854775808", "-9223372036854775809", "18446744073709551615"} {
		if cfg, err := ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\ncache_limits: {ldap_ttl_seconds: "+value+"}\n")); err == nil || cfg != nil {
			t.Fatalf("out-of-range YAML integer accepted: %s %+v %v", value, cfg, err)
		}
	}
}
