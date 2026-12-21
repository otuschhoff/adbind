package config

import (
	"errors"
	"fmt"
	"slices"

	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

// QueryFamilyAccessConfig lists allowed local UIDs for a sensitive query family;
// an empty list authorizes nobody, including root.
type QueryFamilyAccessConfig struct {
	AllowedUIDs []uint32 `yaml:"allowed_uids" json:"allowed_uids"`
}

// QueryAccessConfig keeps SSH, sudo and InfoPipe allowlists independent of each
// other and of public provider enablement.
type QueryAccessConfig struct {
	SSH      QueryFamilyAccessConfig `yaml:"ssh" json:"ssh"`
	Sudo     QueryFamilyAccessConfig `yaml:"sudo" json:"sudo"`
	InfoPipe QueryFamilyAccessConfig `yaml:"infopipe" json:"infopipe"`
}

// Policy constructs an immutable sensitive-family policy from copied UID data.
// Public or unknown families are rejected rather than implicitly authorized.
func (c QueryAccessConfig) Policy(family queryaccess.Family) (queryaccess.Policy, error) {
	var allowed []uint32
	switch family {
	case queryaccess.SSH:
		allowed = c.SSH.AllowedUIDs
	case queryaccess.Sudo:
		allowed = c.Sudo.AllowedUIDs
	case queryaccess.InfoPipe:
		allowed = c.InfoPipe.AllowedUIDs
	case queryaccess.Winbind, queryaccess.NSS, queryaccess.NSLCD, queryaccess.UserDB, queryaccess.Autofs:
		fallthrough
	default:
		return queryaccess.Policy{}, fmt.Errorf("no sensitive query access configuration for family %q", family)
	}
	policy, err := queryaccess.NewPolicy(family, allowed)
	if err != nil {
		return policy, fmt.Errorf("build %s query access policy: %w", family, err)
	}
	return policy, nil
}

func (c QueryAccessConfig) clone() QueryAccessConfig {
	c.SSH.AllowedUIDs = slices.Clone(c.SSH.AllowedUIDs)
	c.Sudo.AllowedUIDs = slices.Clone(c.Sudo.AllowedUIDs)
	c.InfoPipe.AllowedUIDs = slices.Clone(c.InfoPipe.AllowedUIDs)
	return c
}

// EffectiveQueryAccess requires Linux policy and validates all sensitive-family
// allowlists, returning slices detached from the source configuration.
func (c *Config) EffectiveQueryAccess() (QueryAccessConfig, error) {
	if c == nil || c.Profile() != LinuxWinbindProfile {
		return QueryAccessConfig{}, errors.New("identity query access requires linux_winbind")
	}
	var access QueryAccessConfig
	if c.IdentityQueries != nil {
		access = c.IdentityQueries.Access.clone()
	}
	for _, family := range [...]queryaccess.Family{queryaccess.SSH, queryaccess.Sudo, queryaccess.InfoPipe} {
		if _, err := access.Policy(family); err != nil {
			return QueryAccessConfig{}, fmt.Errorf("identity_queries.access.%s: %w", family, err)
		}
	}
	return access, nil
}
