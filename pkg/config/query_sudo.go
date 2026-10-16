package config

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

func (c *Config) EffectiveQuerySudo() (QueryDatabaseConfig, error) {
	var policy QueryDatabaseConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.Sudo
	}
	if policy.Schema != "" && policy.Schema != "sudo-ldap-ad" {
		return policy, fmt.Errorf("identity_queries.sudo.schema must be sudo-ldap-ad")
	}
	if policy.BaseDN != "" {
		if err := directoryquery.ValidateBase(policy.BaseDN, c.Domain.DNSDomain); err != nil {
			return policy, fmt.Errorf("identity_queries.sudo: %w", err)
		}
	}
	if policy.Enabled && (policy.Schema == "" || policy.BaseDN == "") {
		return policy, fmt.Errorf("identity_queries.sudo requires explicit schema and base_dn")
	}
	return policy, nil
}
func (c *Config) SSSDSudoEnabled() bool { return c.queryKindEnabled("sssd-sudo") }
