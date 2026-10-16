package config

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

func (c *Config) EffectiveQuerySubIDs() (QueryDatabaseConfig, error) {
	var policy QueryDatabaseConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.SubIDs
	}
	if policy.Schema != "" && policy.Schema != "ipa-subid-ad" {
		return policy, fmt.Errorf("identity_queries.subids.schema must be ipa-subid-ad")
	}
	if policy.BaseDN != "" {
		if err := directoryquery.ValidateBase(policy.BaseDN, c.Domain.DNSDomain); err != nil {
			return policy, fmt.Errorf("identity_queries.subids: %w", err)
		}
	}
	if policy.Enabled && (policy.Schema == "" || policy.BaseDN == "") {
		return policy, fmt.Errorf("identity_queries.subids requires explicit schema and base_dn")
	}
	return policy, nil
}
