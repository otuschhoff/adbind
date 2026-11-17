package config

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

// QuerySSHConfig keeps authorized-user keys and known-host keys independently
// opt-in; caller access and provider enablement are separate policies.
type QuerySSHConfig struct {
	Users QueryDatabaseConfig `yaml:"users" json:"users"`
	Hosts QueryDatabaseConfig `yaml:"hosts" json:"hosts"`
}

// EffectiveQuerySSH validates openssh-lpk-ad policy for users and hosts,
// requiring explicit schema and domain-owned base DNs when enabled.
func (c *Config) EffectiveQuerySSH() (QuerySSHConfig, error) {
	var policies QuerySSHConfig
	if c.IdentityQueries != nil {
		policies = c.IdentityQueries.SSH
	}
	for _, entry := range []struct {
		name   string
		policy QueryDatabaseConfig
	}{{"users", policies.Users}, {"hosts", policies.Hosts}} {
		p := entry.policy
		if p.Schema != "" && p.Schema != "openssh-lpk-ad" {
			return policies, fmt.Errorf("identity_queries.ssh.%s.schema must be openssh-lpk-ad", entry.name)
		}
		if p.BaseDN != "" {
			if err := directoryquery.ValidateBase(p.BaseDN, c.Domain.DNSDomain); err != nil {
				return policies, fmt.Errorf("identity_queries.ssh.%s: %w", entry.name, err)
			}
		}
		if p.Enabled && (p.Schema == "" || p.BaseDN == "") {
			return policies, fmt.Errorf("identity_queries.ssh.%s requires explicit schema and base_dn", entry.name)
		}
	}
	return policies, nil
}

// SSSDSSHEnabled reports an enabled SSH endpoint in Linux policy, not user/host
// key enablement, caller authorization or runtime availability.
func (c *Config) SSSDSSHEnabled() bool { return c.queryKindEnabled("sssd-ssh") }
