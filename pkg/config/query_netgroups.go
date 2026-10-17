package config

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/netgroup"
)

type QueryNetgroupsConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Schema  string `yaml:"schema" json:"schema"`
	BaseDN  string `yaml:"base_dn" json:"base_dn"`
}

func (c *Config) QueryNetgroupsEnabled() bool {
	return c != nil && c.Profile() == LinuxWinbindProfile && c.IdentityQueries != nil &&
		c.IdentityQueries.Netgroups.Enabled && (c.SSSDNSSEnabled() || c.NSLCDEnabled())
}

func (c *Config) EffectiveQueryNetgroups() (QueryNetgroupsConfig, error) {
	var policy QueryNetgroupsConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.Netgroups
	}
	if policy.Schema != "" && policy.Schema != "rfc2307" {
		return policy, fmt.Errorf("identity_queries.netgroups.schema must be rfc2307 (on AD with objectGUID/uSNChanged)")
	}
	if policy.BaseDN != "" {
		if err := netgroup.ValidateBase(policy.BaseDN, c.Domain.DNSDomain); err != nil {
			return policy, fmt.Errorf("identity_queries.netgroups: %w", err)
		}
	}
	if policy.Enabled && (policy.Schema == "" || policy.BaseDN == "") {
		return policy, fmt.Errorf("identity_queries.netgroups requires an explicit schema and base_dn before enabling")
	}
	return policy, nil
}
