package config

import (
	"fmt"
	"slices"

	"github.com/otuschhoff/adbind/pkg/wins"
)

type QueryWINSConfig struct {
	Enabled                bool     `yaml:"enabled" json:"enabled"`
	Server                 string   `yaml:"server" json:"server"`
	AllowedReverseNetworks []string `yaml:"allowed_reverse_networks" json:"allowed_reverse_networks"`
}

func (c *Config) EffectiveQueryWINS() (QueryWINSConfig, error) {
	var policy QueryWINSConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.WINS
	}
	policy.AllowedReverseNetworks = slices.Clone(policy.AllowedReverseNetworks)
	if policy.Enabled || policy.Server != "" || len(policy.AllowedReverseNetworks) != 0 {
		if _, err := wins.ParseConfig(policy.Server, policy.AllowedReverseNetworks); err != nil {
			return policy, fmt.Errorf("identity_queries.wins: %w", err)
		}
	}
	return policy, nil
}
