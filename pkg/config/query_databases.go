package config

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

// QueryDatabaseConfig reuses the opt-in schema/base-DN shape; each query family
// validates its own schema rather than inheriting netgroup schema rules.
type QueryDatabaseConfig = QueryNetgroupsConfig

// QueryDatabasesConfig keeps services, hosts and networks independently opt-in.
type QueryDatabasesConfig struct {
	Services QueryDatabaseConfig `json:"services"`
	Hosts    QueryDatabaseConfig `json:"hosts"`
	Networks QueryDatabaseConfig `json:"networks"`
}

// EffectiveQueryDatabases validates rfc2307-ad schemas and domain-owned bases,
// requiring both explicitly before enabling a database. It performs no queries.
func (c *Config) EffectiveQueryDatabases() (QueryDatabasesConfig, error) {
	var result QueryDatabasesConfig
	if c.IdentityQueries != nil {
		result = QueryDatabasesConfig{c.IdentityQueries.Services, c.IdentityQueries.Hosts, c.IdentityQueries.Networks}
	}
	for _, entry := range []struct {
		name   string
		policy QueryDatabaseConfig
	}{
		{"services", result.Services}, {"hosts", result.Hosts}, {"networks", result.Networks},
	} {
		policy := entry.policy
		if policy.Schema != "" && policy.Schema != "rfc2307-ad" {
			return result, fmt.Errorf("identity_queries.%s.schema must be rfc2307-ad", entry.name)
		}
		if policy.BaseDN != "" {
			if err := directoryquery.ValidateBase(policy.BaseDN, c.Domain.DNSDomain); err != nil {
				return result, fmt.Errorf("identity_queries.%s: %w", entry.name, err)
			}
		}
		if policy.Enabled && (policy.Schema == "" || policy.BaseDN == "") {
			return result, fmt.Errorf("identity_queries.%s requires explicit schema and base_dn before enabling", entry.name)
		}
	}
	return result, nil
}

// QueryDirectoryReadsEnabled detects opt-in AD-backed query families paired
// with compatible providers, not basic identity lookup activity or validity.
func (c *Config) QueryDirectoryReadsEnabled() bool {
	if c != nil && c.SSSDSudoEnabled() && c.IdentityQueries != nil && c.IdentityQueries.Sudo.Enabled {
		return true
	}
	if c != nil && c.SSSDSSHEnabled() && c.IdentityQueries != nil && (c.IdentityQueries.SSH.Users.Enabled || c.IdentityQueries.SSH.Hosts.Enabled) {
		return true
	}
	if c != nil && c.SSSDAutofsEnabled() && c.IdentityQueries != nil && c.IdentityQueries.Automount.Enabled {
		return true
	}
	if c.QueryNetgroupsEnabled() {
		return true
	}
	if c == nil || c.IdentityQueries == nil {
		return false
	}
	return (c.SSSDNSSEnabled() || c.NSLCDEnabled()) &&
		(c.IdentityQueries.Services.Enabled || c.IdentityQueries.Hosts.Enabled || c.IdentityQueries.Networks.Enabled) ||
		c.SSSDNSSEnabled() && (c.IdentityQueries.SubIDs.Enabled || c.IdentityQueries.Certificates.Enabled)
}
