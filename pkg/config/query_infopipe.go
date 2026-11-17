package config

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// QueryInfoPipeConfig binds opt-in bus queries to a frozen profile and request
// limits; it does not own D-Bus client connections.
type QueryInfoPipeConfig struct {
	Enabled bool           `yaml:"enabled" json:"enabled"`
	Profile string         `yaml:"profile" json:"profile"`
	Limits  netutil.Limits `yaml:"limits" json:"limits"`
}

// InfoPipeEnabled reports the configured flag, not profile validity, caller
// authorization or runtime availability; a nil receiver reports false.
func (c *Config) InfoPipeEnabled() bool {
	return c != nil && c.IdentityQueries != nil && c.IdentityQueries.InfoPipe.Enabled
}

// EffectiveQueryInfoPipe validates the frozen profile and resolves child request
// limits, rejecting connection-count limits owned by the bus.
func (c *Config) EffectiveQueryInfoPipe() (QueryInfoPipeConfig, error) {
	var policy QueryInfoPipeConfig
	if c.IdentityQueries != nil {
		policy = c.IdentityQueries.InfoPipe
	}
	if policy.Profile != "" {
		if _, err := protocol.SSSDProfileByID(policy.Profile); err != nil {
			return policy, fmt.Errorf("identity_queries.infopipe.profile: %w", err)
		}
	}
	if policy.Enabled && policy.Profile == "" {
		return policy, errors.New("identity_queries.infopipe requires an exact frozen profile")
	}
	if policy.Limits.MaxConnections != 0 {
		return policy, errors.New("identity_queries.infopipe.limits.max_connections is not applicable to bus-owned client connections")
	}
	limits, err := netutil.ChildLimits(c.ServiceLimits, policy.Limits)
	if err != nil {
		return policy, fmt.Errorf("identity_queries.infopipe.limits: %w", err)
	}
	policy.Limits = limits
	if policy.Enabled && limits.MaxBytes < netutil.InfoPipeRequestBytes {
		return policy, errors.New("identity_queries.infopipe max_bytes cannot reserve a complete query")
	}
	return policy, nil
}

// InfoPipeRuntimeAvailable reports the qualified Linux/amd64 platform tuple,
// without checking bus connectivity, authorization or configured enablement.
func InfoPipeRuntimeAvailable() bool {
	return runtime.GOOS == "linux" && runtime.GOARCH == "amd64"
}
