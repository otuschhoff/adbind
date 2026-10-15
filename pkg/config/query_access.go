package config

import (
	"fmt"
	"slices"

	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

type QueryFamilyAccessConfig struct {
	AllowedUIDs []uint32 `yaml:"allowed_uids" json:"allowed_uids"`
}

type QueryAccessConfig struct {
	SSH      QueryFamilyAccessConfig `yaml:"ssh" json:"ssh"`
	Sudo     QueryFamilyAccessConfig `yaml:"sudo" json:"sudo"`
	InfoPipe QueryFamilyAccessConfig `yaml:"infopipe" json:"infopipe"`
}

func (c QueryAccessConfig) Policy(family queryaccess.Family) (queryaccess.Policy, error) {
	switch family {
	case queryaccess.SSH:
		return queryaccess.NewPolicy(family, c.SSH.AllowedUIDs)
	case queryaccess.Sudo:
		return queryaccess.NewPolicy(family, c.Sudo.AllowedUIDs)
	case queryaccess.InfoPipe:
		return queryaccess.NewPolicy(family, c.InfoPipe.AllowedUIDs)
	default:
		return queryaccess.Policy{}, fmt.Errorf("no sensitive query access configuration for family %q", family)
	}
}

func (c QueryAccessConfig) clone() QueryAccessConfig {
	c.SSH.AllowedUIDs = slices.Clone(c.SSH.AllowedUIDs)
	c.Sudo.AllowedUIDs = slices.Clone(c.Sudo.AllowedUIDs)
	c.InfoPipe.AllowedUIDs = slices.Clone(c.InfoPipe.AllowedUIDs)
	return c
}

func (c *Config) EffectiveQueryAccess() (QueryAccessConfig, error) {
	if c.Profile() != LinuxWinbindProfile {
		return QueryAccessConfig{}, fmt.Errorf("identity query access requires linux_winbind")
	}
	var access QueryAccessConfig
	if c.IdentityQueries != nil {
		access = c.IdentityQueries.Access.clone()
	}
	for _, family := range []queryaccess.Family{queryaccess.SSH, queryaccess.Sudo, queryaccess.InfoPipe} {
		if _, err := access.Policy(family); err != nil {
			return QueryAccessConfig{}, fmt.Errorf("identity_queries.access.%s: %w", family, err)
		}
	}
	return access, nil
}
