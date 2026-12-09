package config

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

// EffectiveQueryCertificates requires explicit enabled schema/base-DN policy
// for exact AD userCertificate lookup; it does not establish certificate trust.
func (c *Config) EffectiveQueryCertificates() (QueryDatabaseConfig, error) {
	var policy QueryDatabaseConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.Certificates
	}
	if policy.Schema != "" && policy.Schema != "ad-usercertificate-exact" {
		return policy, errors.New("identity_queries.certificates.schema must be ad-usercertificate-exact")
	}
	if policy.BaseDN != "" {
		if err := directoryquery.ValidateBase(policy.BaseDN, c.Domain.DNSDomain); err != nil {
			return policy, fmt.Errorf("identity_queries.certificates: %w", err)
		}
	}
	if policy.Enabled && (policy.Schema == "" || policy.BaseDN == "") {
		return policy, errors.New("identity_queries.certificates requires explicit schema and base_dn")
	}
	return policy, nil
}
