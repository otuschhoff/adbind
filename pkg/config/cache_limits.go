package config

import (
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

const (
	// DefaultWatchedDNLimit bounds watch registration when no limit is configured.
	DefaultWatchedDNLimit = 4096
	maxWatchedDNCount     = 100000
	maxLDAPCacheEntries   = 1000000
	maxLDAPCacheBytes     = 1 << 30
	maxLDAPTTLSeconds     = 86400
)

func (limits CacheLimitsConfig) withDefaults() CacheLimitsConfig {
	ldap := ldapcache.DefaultPolicy()
	for _, setting := range [...]struct {
		value    *int
		fallback int
	}{
		{&limits.DNSMaxEntries, dns.DefaultCacheMaxEntries},
		{&limits.DNSMaxBytes, dns.DefaultCacheMaxBytes},
		{&limits.LDAPMaxEntries, ldap.MaxEntries},
		{&limits.LDAPMaxBytes, ldap.MaxBytes},
		{&limits.LDAPMaxRecordBytes, ldap.MaxRecordBytes},
		{&limits.LDAPTTLSeconds, int(ldap.TTL / time.Second)},
		{&limits.WatchedDNLimit, DefaultWatchedDNLimit},
	} {
		if *setting.value == 0 {
			*setting.value = setting.fallback
		}
	}
	return limits
}

func (limits CacheLimitsConfig) validate() error {
	for _, value := range [...]int{limits.DNSMaxEntries, limits.DNSMaxBytes, limits.LDAPMaxEntries, limits.LDAPMaxBytes, limits.LDAPMaxRecordBytes, limits.LDAPTTLSeconds, limits.WatchedDNLimit} {
		if value < 0 {
			return errors.New("cache_limits values must be non-negative; zero selects defaults")
		}
	}
	if limits.DNSMaxEntries > dns.MaxCacheEntries || limits.LDAPMaxEntries > maxLDAPCacheEntries ||
		limits.WatchedDNLimit > maxWatchedDNCount || limits.DNSMaxBytes > dns.MaxCacheBytes ||
		limits.LDAPMaxBytes > maxLDAPCacheBytes || limits.LDAPTTLSeconds > maxLDAPTTLSeconds {
		return errors.New("cache_limits exceeds supported maximum")
	}
	effective := limits.withDefaults()
	if effective.DNSMaxBytes < dns.MinCacheBytes || effective.LDAPMaxBytes < ldapcache.MinBytes ||
		effective.LDAPMaxRecordBytes < ldapcache.MinRecordBytes || effective.LDAPMaxRecordBytes > effective.LDAPMaxBytes {
		return errors.New("invalid cache_limits byte limits")
	}
	return nil
}

// LDAPPolicy validates configuration bounds before converting seconds to a
// duration. The low-level cache API intentionally has no configuration ceiling.
func (limits CacheLimitsConfig) LDAPPolicy() (ldapcache.Policy, error) {
	if err := limits.validate(); err != nil {
		return ldapcache.Policy{}, err
	}
	policy, err := ldapcache.NormalizePolicy(ldapcache.Policy{
		TTL:        time.Duration(limits.LDAPTTLSeconds) * time.Second,
		MaxEntries: limits.LDAPMaxEntries, MaxBytes: limits.LDAPMaxBytes, MaxRecordBytes: limits.LDAPMaxRecordBytes,
	})
	if err != nil {
		return policy, fmt.Errorf("normalize ldap cache limits: %w", err)
	}
	return policy, nil
}
