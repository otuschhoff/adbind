package config

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

// EffectiveQuerySubIDs validates ipa-subid-ad policy with an explicit enabled
// schema and domain-owned base; it does not allocate subordinate IDs.
func (c *Config) EffectiveQuerySubIDs() (QueryDatabaseConfig, error) {
	var policy QueryDatabaseConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.SubIDs
	}
	if policy.Schema != "" && policy.Schema != "ipa-subid-ad" {
		return policy, errors.New("identity_queries.subids.schema must be ipa-subid-ad")
	}
	if policy.BaseDN != "" {
		if err := directoryquery.ValidateBase(policy.BaseDN, c.Domain.DNSDomain); err != nil {
			return policy, fmt.Errorf("identity_queries.subids: %w", err)
		}
	}
	if policy.Enabled && (policy.Schema == "" || policy.BaseDN == "") {
		return policy, errors.New("identity_queries.subids requires explicit schema and base_dn")
	}
	return policy, nil
}
