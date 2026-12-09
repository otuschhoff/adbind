package config

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

// EffectiveQuerySudo validates sudo-ldap-ad policy and explicit enabled scope;
// it neither authorizes a local caller nor installs sudo rules.
func (c *Config) EffectiveQuerySudo() (QueryDatabaseConfig, error) {
	var policy QueryDatabaseConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.Sudo
	}
	if policy.Schema != "" && policy.Schema != "sudo-ldap-ad" {
		return policy, errors.New("identity_queries.sudo.schema must be sudo-ldap-ad")
	}
	if policy.BaseDN != "" {
		if err := directoryquery.ValidateBase(policy.BaseDN, c.Domain.DNSDomain); err != nil {
			return policy, fmt.Errorf("identity_queries.sudo: %w", err)
		}
	}
	if policy.Enabled && (policy.Schema == "" || policy.BaseDN == "") {
		return policy, errors.New("identity_queries.sudo requires explicit schema and base_dn")
	}
	return policy, nil
}

// SSSDSudoEnabled reports an enabled sudo endpoint in Linux policy, not rule
// query enablement, caller authorization or runtime availability.
func (c *Config) SSSDSudoEnabled() bool { return c.queryKindEnabled("sssd-sudo") }
