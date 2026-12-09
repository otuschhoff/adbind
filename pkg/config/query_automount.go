package config

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
)

// QueryAutomountConfig never enables the mount synchronization worker.
type QueryAutomountConfig struct {
	Enabled   bool   `yaml:"enabled" json:"enabled"`
	Schema    string `yaml:"schema" json:"schema"`
	BaseDN    string `yaml:"base_dn" json:"base_dn"`
	MasterMap string `yaml:"master_map" json:"master_map"`
}

// EffectiveQueryAutomount validates read-only map policy and explicit enabled
// settings without enabling synchronization or installing mount units.
func (c *Config) EffectiveQueryAutomount() (QueryAutomountConfig, error) {
	var policy QueryAutomountConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.Automount
	}
	if policy.Enabled && (policy.Schema == "" || policy.BaseDN == "" || policy.MasterMap == "") {
		return policy, errors.New("identity_queries.automount requires explicit schema, base_dn and master_map")
	}
	if policy.MasterMap != "" {
		if _, err := automountmap.Validate([]automountmap.Map{{Name: policy.MasterMap}}); err != nil {
			return policy, fmt.Errorf("identity_queries.automount.master_map: %w", err)
		}
	}
	if policy.BaseDN != "" {
		if err := directoryquery.ValidateBase(policy.BaseDN, c.Domain.DNSDomain); err != nil {
			return policy, fmt.Errorf("identity_queries.automount: %w", err)
		}
	}
	validation := c.snapshotRequired()
	validation.AutomountSync = &AutomountSyncConfig{BaseDN: policy.BaseDN, Schema: policy.Schema, MasterMap: policy.MasterMap}
	if _, err := validation.EffectiveAutomountSync(); err != nil {
		return policy, fmt.Errorf("identity_queries.automount: %w", err)
	}
	return policy, nil
}

// SSSDAutofsEnabled reports a configured autofs endpoint in Linux policy, not
// query-family enablement, runtime availability or mount synchronization.
func (c *Config) SSSDAutofsEnabled() bool { return c.queryKindEnabled("sssd-autofs") }
