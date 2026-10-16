package config

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

type QuerySSHConfig struct {
	Users QueryDatabaseConfig `yaml:"users" json:"users"`
	Hosts QueryDatabaseConfig `yaml:"hosts" json:"hosts"`
}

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

func (c *Config) SSSDSSHEnabled() bool { return c.queryKindEnabled("sssd-ssh") }
