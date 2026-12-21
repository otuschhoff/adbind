package config

import (
	"errors"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/ldappolicy"
	"github.com/otuschhoff/ldap/v3"
)

// AutomountDuration accepts Go duration strings and bare YAML zero, never
// interpreting an integer as nanoseconds.
type AutomountDuration time.Duration

// UnmarshalYAML accepts a scalar duration string or bare integer zero, leaving
// the receiver unchanged when parsing fails.
func (d *AutomountDuration) UnmarshalYAML(node *yaml.Node) error {
	if node == nil || node.Kind != yaml.ScalarNode || (node.Tag != "!!str" && (node.Tag != "!!int" || node.Value != "0")) {
		return errors.New("automount duration requires a duration string or zero")
	}
	value, err := time.ParseDuration(node.Value)
	if err != nil {
		return errors.New("invalid automount duration")
	}
	*d = AutomountDuration(value)
	return nil
}

// MarshalYAML emits a Go duration string, including "0s" for zero.
func (d AutomountDuration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// AutomountSyncConfig opts into mount synchronization; nil duration overrides
// select defaults rather than explicit zero durations.
type AutomountSyncConfig struct {
	Enabled           bool               `yaml:"enabled"`
	BaseDN            string             `yaml:"base_dn"`
	Schema            string             `yaml:"schema"`
	MasterMap         string             `yaml:"master_map"`
	RefreshInterval   *AutomountDuration `yaml:"refresh_interval"`
	IdleTimeout       *AutomountDuration `yaml:"idle_timeout"`
	MountTimeout      *AutomountDuration `yaml:"mount_timeout"`
	AllowedMountRoots []string           `yaml:"allowed_mount_roots"`
	AllowedFSTypes    []string           `yaml:"allowed_fstypes"`
}

// AutomountRequirements describes required privileges and host paths, not the
// results of inspecting the current host.
type AutomountRequirements struct {
	RootRequired    bool   `json:"root_required"`
	SystemdRequired bool   `json:"systemd_required"`
	UnitDirectory   string `json:"unit_directory"`
	StateDirectory  string `json:"state_directory"`
}

// EffectiveAutomountSync contains resolved synchronization policy with copied
// mount-root and filesystem allowlists; it does not represent installed units.
type EffectiveAutomountSync struct {
	Enabled           bool                  `json:"enabled"`
	BaseDN            string                `json:"base_dn"`
	Schema            string                `json:"schema"`
	MasterMap         string                `json:"master_map"`
	RefreshInterval   time.Duration         `json:"refresh_interval"`
	IdleTimeout       time.Duration         `json:"idle_timeout"`
	MountTimeout      time.Duration         `json:"mount_timeout"`
	PageSize          int                   `json:"page_size"`
	AllowedMountRoots []string              `json:"allowed_mount_roots"`
	AllowedFSTypes    []string              `json:"allowed_fstypes"`
	Requirements      AutomountRequirements `json:"requirements"`
}

// AutomountSyncEnabled requires an explicit enablement in Linux profile policy;
// it does not check the current OS, privileges or systemd availability.
func (c *Config) AutomountSyncEnabled() bool {
	return c != nil && c.Profile() == LinuxWinbindProfile && c.AutomountSync != nil && c.AutomountSync.Enabled
}

const (
	defaultAutomountRefresh  = 5 * time.Minute
	minAutomountRefresh      = 30 * time.Second
	maxAutomountRefresh      = 24 * time.Hour
	defaultAutomountIdle     = 5 * time.Minute
	maxAutomountIdle         = 24 * time.Hour
	defaultAutomountMount    = 90 * time.Second
	maxAutomountMount        = time.Hour
	maxAutomountMasterMap    = 255
	maxAutomountBaseDNBytes  = 4096
	maxAutomountMountRoots   = 64
	defaultAutomountPageSize = 500
	maxAutomountPageSize     = 1000
)

// EffectiveAutomountSync validates policy only; it never inspects host resources.
func (c *Config) EffectiveAutomountSync() (EffectiveAutomountSync, error) {
	if c == nil {
		return EffectiveAutomountSync{}, errors.New("configuration is required")
	}
	raw := AutomountSyncConfig{}
	if c.AutomountSync != nil {
		raw = *c.AutomountSync
	}
	if raw.Enabled && (c.Profile() != LinuxWinbindProfile || runtime.GOOS != osLinux) {
		return EffectiveAutomountSync{}, errors.New("automount_sync.enabled requires Linux and runtime.profile: linux_winbind")
	}
	settings := EffectiveAutomountSync{
		Enabled: raw.Enabled, BaseDN: raw.BaseDN,
		Schema: defaultString(raw.Schema, "rfc2307bis"), MasterMap: defaultString(raw.MasterMap, "auto.master"),
		RefreshInterval:   automountDuration(raw.RefreshInterval, defaultAutomountRefresh),
		IdleTimeout:       automountDuration(raw.IdleTimeout, defaultAutomountIdle),
		MountTimeout:      automountDuration(raw.MountTimeout, defaultAutomountMount),
		PageSize:          c.AutomountPageSize(),
		AllowedMountRoots: slices.Clone(raw.AllowedMountRoots), AllowedFSTypes: slices.Clone(raw.AllowedFSTypes),
		Requirements: AutomountRequirements{
			RootRequired: true, SystemdRequired: true,
			UnitDirectory: "/etc/systemd/system", StateDirectory: "/var/lib/adbind/automount-sync",
		},
	}
	if settings.AllowedFSTypes == nil {
		settings.AllowedFSTypes = []string{"nfs", "nfs4", "cifs"}
	}
	switch settings.Schema {
	case "rfc2307bis", "nis", "sun":
	default:
		return EffectiveAutomountSync{}, errors.New("automount_sync.schema must be rfc2307bis, nis or sun")
	}
	if !automountText(settings.MasterMap, maxAutomountMasterMap) {
		return EffectiveAutomountSync{}, errors.New("automount_sync.master_map must be a nonempty map name of at most 255 bytes without control characters")
	}
	if err := validateAutomountBaseDN(settings.BaseDN, settings.Enabled); err != nil {
		return EffectiveAutomountSync{}, err
	}
	if err := validateAutomountIntervals(&settings); err != nil {
		return EffectiveAutomountSync{}, err
	}
	if err := validateAutomountMountRoots(settings.AllowedMountRoots, settings.Enabled); err != nil {
		return EffectiveAutomountSync{}, err
	}
	if err := validateAutomountFSTypes(settings.AllowedFSTypes); err != nil {
		return EffectiveAutomountSync{}, err
	}
	return settings, nil
}

func validateAutomountBaseDN(base string, enabled bool) error {
	if base == "" {
		if enabled {
			return errors.New("automount_sync.base_dn is required when enabled")
		}
		return nil
	}
	if !automountText(base, maxAutomountBaseDNBytes) {
		return errors.New("automount_sync.base_dn must be a valid OU DN of at most 4096 bytes")
	}
	dn, err := ldap.ParseDN(base)
	if err != nil || len(dn.RDNs) == 0 {
		return errors.New("automount_sync.base_dn must be a nonempty LDAP OU DN")
	}
	for _, rdn := range dn.RDNs {
		for _, attribute := range rdn.Attributes {
			if !ldappolicy.DNAttributeType(attribute.Type) || !automountText(attribute.Value, maxAutomountBaseDNBytes) {
				return errors.New("automount_sync.base_dn contains an invalid RDN")
			}
		}
	}
	if !slices.ContainsFunc(dn.RDNs[0].Attributes, func(attribute *ldap.AttributeTypeAndValue) bool {
		return strings.EqualFold(attribute.Type, "ou") || attribute.Type == "2.5.4.11"
	}) {
		return errors.New("automount_sync.base_dn must identify an OU")
	}
	return nil
}

func validateAutomountIntervals(settings *EffectiveAutomountSync) error {
	if settings.RefreshInterval < minAutomountRefresh || settings.RefreshInterval > maxAutomountRefresh {
		return errors.New("automount_sync.refresh_interval must be between 30s and 24h")
	}
	if settings.IdleTimeout != 0 && (settings.IdleTimeout < time.Second || settings.IdleTimeout > maxAutomountIdle) {
		return errors.New("automount_sync.idle_timeout must be zero or between 1s and 24h")
	}
	if settings.MountTimeout < time.Second || settings.MountTimeout > maxAutomountMount {
		return errors.New("automount_sync.mount_timeout must be between 1s and 1h")
	}
	return nil
}

func validateAutomountMountRoots(roots []string, enabled bool) error {
	if len(roots) > maxAutomountMountRoots || (len(roots) == 0 && (roots != nil || enabled)) {
		return errors.New("automount_sync.allowed_mount_roots requires 1-64 paths when supplied or enabled")
	}
	seen := make(map[string]bool, len(roots))
	for _, root := range roots {
		if !automountText(root, maxAutomountBaseDNBytes) || !path.IsAbs(root) || path.Clean(root) != root || root == "/" || seen[root] {
			return errors.New("automount_sync.allowed_mount_roots must contain unique canonical absolute paths other than /")
		}
		seen[root] = true
	}
	return nil
}

func validateAutomountFSTypes(types []string) error {
	supported := [...]string{"nfs", "nfs4", "cifs", "ext4", "xfs", "btrfs", "iso9660", "none"}
	if len(types) == 0 || len(types) > len(supported) {
		return errors.New("automount_sync.allowed_fstypes must be a nonempty subset of supported types")
	}
	seen := make(map[string]bool, len(types))
	for _, fstype := range types {
		if !slices.Contains(supported[:], fstype) || seen[fstype] {
			return errors.New("automount_sync.allowed_fstypes contains an unsupported or duplicate type")
		}
		seen[fstype] = true
	}
	return nil
}

func automountDuration(raw *AutomountDuration, fallback time.Duration) time.Duration {
	if raw == nil {
		return fallback
	}
	return time.Duration(*raw)
}

// AutomountPageSize uses 500 for an unset LDAP page size or the loader's default
// of 1000, and caps larger sizes at 1000. Lower explicit values are not validated here.
func (c *Config) AutomountPageSize() int {
	if c == nil || c.LDAP.PageSize == 0 || c.ldapPageSizeDefaulted && c.LDAP.PageSize == maxAutomountPageSize {
		return defaultAutomountPageSize
	}
	if c.LDAP.PageSize > maxAutomountPageSize {
		return maxAutomountPageSize
	}
	return c.LDAP.PageSize
}

func automountText(value string, maxBytes int) bool {
	return value != "" && len(value) <= maxBytes && utf8.ValidString(value) && strings.TrimSpace(value) != "" &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func (c *Config) cloneAutomount() {
	c.AutomountSync = cloneValue(c.AutomountSync)
	if c.AutomountSync == nil {
		return
	}
	policy := c.AutomountSync
	policy.RefreshInterval = cloneValue(policy.RefreshInterval)
	policy.IdleTimeout = cloneValue(policy.IdleTimeout)
	policy.MountTimeout = cloneValue(policy.MountTimeout)
	policy.AllowedMountRoots = slices.Clone(policy.AllowedMountRoots)
	policy.AllowedFSTypes = slices.Clone(policy.AllowedFSTypes)
}
