package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	// LegacyQueryEndpoint reserves the endpoint supplied by socket_path/protocol_version.
	LegacyQueryEndpoint = "winbind-legacy"
	// LegacyQueryProfile reserves the legacy endpoint's compatibility profile.
	LegacyQueryProfile = "adbind-existing"
	// MaxQueryEndpoints excludes the automatically added legacy endpoint.
	MaxQueryEndpoints = 16
)

var (
	queryName    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
	queryProfile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)
)

// IdentityQueriesConfig keeps provider enablement separate from query-family
// policy, caller access and the enumeration opt-in.
type IdentityQueriesConfig struct {
	Endpoints    []QueryEndpointConfig `yaml:"endpoints" json:"endpoints"`
	Access       QueryAccessConfig     `yaml:"access" json:"access"`
	Netgroups    QueryNetgroupsConfig  `yaml:"netgroups" json:"netgroups"`
	Services     QueryDatabaseConfig   `yaml:"services" json:"services"`
	Hosts        QueryDatabaseConfig   `yaml:"hosts" json:"hosts"`
	Networks     QueryDatabaseConfig   `yaml:"networks" json:"networks"`
	Automount    QueryAutomountConfig  `yaml:"automount" json:"automount"`
	SSH          QuerySSHConfig        `yaml:"ssh" json:"ssh"`
	Sudo         QueryDatabaseConfig   `yaml:"sudo" json:"sudo"`
	SubIDs       QueryDatabaseConfig   `yaml:"subids" json:"subids"`
	Certificates QueryDatabaseConfig   `yaml:"certificates" json:"certificates"`
	WINS         QueryWINSConfig       `yaml:"wins" json:"wins"`
	InfoPipe     QueryInfoPipeConfig   `yaml:"infopipe" json:"infopipe"`
	Enumeration  struct {
		Enabled bool `yaml:"enabled" json:"enabled"`
	} `yaml:"enumeration" json:"enumeration"`
}

// QueryEndpointConfig describes a local provider endpoint and its limits; an
// enabled endpoint still requires codec and runtime qualification.
type QueryEndpointConfig struct {
	Name           string         `yaml:"name" json:"name"`
	Enabled        bool           `yaml:"enabled" json:"enabled"`
	Kind           string         `yaml:"kind" json:"kind"`
	Path           string         `yaml:"path" json:"path"`
	Profile        string         `yaml:"profile" json:"profile"`
	Service        string         `yaml:"service,omitempty" json:"service,omitempty"`
	Mode           string         `yaml:"mode" json:"mode"`
	UID            *int           `yaml:"uid,omitempty" json:"uid,omitempty"`
	GID            *int           `yaml:"gid,omitempty" json:"gid,omitempty"`
	ActivationName string         `yaml:"activation_name,omitempty" json:"activation_name,omitempty"`
	Limits         netutil.Limits `yaml:"limits" json:"limits"`
}

// EffectiveQueryEndpoint records resolved policy and capability gates without
// opening the socket or making a gated codec available.
type EffectiveQueryEndpoint struct {
	QueryEndpointConfig
	Legacy         bool   `json:"legacy"`
	CodecAvailable bool   `json:"codec_available"`
	Enumeration    bool   `json:"enumeration"`
	Netgroups      bool   `json:"netgroups"`
	Services       bool   `json:"services"`
	Hosts          bool   `json:"hosts"`
	Networks       bool   `json:"networks"`
	Automount      bool   `json:"automount,omitempty"`
	SSHUsers       bool   `json:"ssh_users,omitempty"`
	SSHHosts       bool   `json:"ssh_hosts,omitempty"`
	Sudo           bool   `json:"sudo,omitempty"`
	SubIDs         bool   `json:"subids,omitempty"`
	Certificates   bool   `json:"certificates,omitempty"`
	WINS           bool   `json:"wins,omitempty"`
	RuntimeGate    string `json:"runtime_gate,omitempty"`
}

// EffectiveQueryEndpoints performs policy-only validation, without touching the
// filesystem, activation descriptors, credentials or host configuration.
func (c *Config) EffectiveQueryEndpoints() ([]EffectiveQueryEndpoint, error) {
	if c.Profile() != LinuxWinbindProfile {
		return nil, fmt.Errorf("identity query endpoints require linux_winbind")
	}
	if _, err := c.EffectiveQueryAccess(); err != nil {
		return nil, err
	}
	netgroups, err := c.EffectiveQueryNetgroups()
	if err != nil {
		return nil, err
	}
	databases, err := c.EffectiveQueryDatabases()
	if err != nil {
		return nil, err
	}
	automount, err := c.EffectiveQueryAutomount()
	if err != nil {
		return nil, err
	}
	ssh, err := c.EffectiveQuerySSH()
	if err != nil {
		return nil, err
	}
	sudo, err := c.EffectiveQuerySudo()
	if err != nil {
		return nil, err
	}
	subids, err := c.EffectiveQuerySubIDs()
	if err != nil {
		return nil, err
	}
	certificates, err := c.EffectiveQueryCertificates()
	if err != nil {
		return nil, err
	}
	wins, err := c.EffectiveQueryWINS()
	if err != nil {
		return nil, err
	}
	if _, err := c.EffectiveQueryInfoPipe(); err != nil {
		return nil, err
	}
	result := make([]EffectiveQueryEndpoint, 0)
	global := c.ServiceLimits.WithDefaults()
	if c.WinbindEnabled() {
		result = append(result, EffectiveQueryEndpoint{QueryEndpointConfig: QueryEndpointConfig{
			Name: LegacyQueryEndpoint, Enabled: true, Kind: "winbind", Path: c.SocketPath,
			Profile: LegacyQueryProfile, Mode: "0666", Limits: global,
		}, Legacy: true, CodecAvailable: true, Enumeration: true})
	}
	if c.IdentityQueries != nil {
		if len(c.IdentityQueries.Endpoints) > MaxQueryEndpoints {
			return nil, fmt.Errorf("identity_queries supports at most %d explicit endpoints", MaxQueryEndpoints)
		}
		for _, endpoint := range c.IdentityQueries.Endpoints {
			if endpoint.Name == LegacyQueryEndpoint || endpoint.Profile == LegacyQueryProfile {
				return nil, fmt.Errorf("identity_queries: legacy endpoint/profile is reserved for socket_path/protocol_version")
			}
			gate := ""
			available := false
			switch endpoint.Kind {
			case "winbind":
				if _, err := protocol.NativeWinbindProfileByID(endpoint.Profile); err != nil {
					gate = "unknown native winbind profile; select an exact frozen tuple ID"
				} else if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
					gate = "native winbind server is qualified only on Linux amd64"
				} else {
					available = true
				}
			case "sssd-nss", "sssd-autofs", "sssd-ssh", "sssd-sudo":
				if _, err := protocol.SSSDProfileByID(endpoint.Profile); err != nil {
					gate = "unknown SSSD profile; select an exact frozen tuple ID"
				} else if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
					gate = "SSSD server is qualified only on Linux amd64"
				} else {
					available = true
				}
			case "nslcd":
				if _, err := protocol.NSLCDProfileByID(endpoint.Profile); err != nil {
					gate = "unknown nslcd profile; select an exact frozen tuple ID"
				} else if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
					gate = "nslcd server is qualified only on Linux amd64"
				} else {
					available = true
				}
			case "userdb":
				if endpoint.Service == "" {
					endpoint.Service = protocol.UserDBService
				}
				if !protocol.UserDBValidService(endpoint.Service) || filepath.Base(endpoint.Path) != endpoint.Service {
					return nil, fmt.Errorf("identity_queries endpoint %q: userdb requires an owned io.adbind service matching its socket basename", endpoint.Name)
				}
				if _, err := protocol.UserDBProfileByID(endpoint.Profile); err != nil {
					gate = "unknown userdb profile; select an exact frozen tuple ID"
				} else if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
					gate = "userdb server is qualified only on Linux amd64"
				} else {
					available = true
				}
			default:
				return nil, fmt.Errorf("identity_queries endpoint %q: kind must be winbind, sssd-nss, sssd-autofs, sssd-ssh, sssd-sudo, nslcd or userdb (no authentication/private sockets)", endpoint.Name)
			}
			if endpoint.Kind != "userdb" && endpoint.Service != "" {
				return nil, fmt.Errorf("identity_queries endpoint %q: service is only defined for userdb providers", endpoint.Name)
			}
			endpoint.UID, endpoint.GID = cloneValue(endpoint.UID), cloneValue(endpoint.GID)
			if endpoint.Mode == "" {
				endpoint.Mode = "0666"
			}
			limits, err := netutil.ChildLimits(global, endpoint.Limits)
			if err != nil {
				return nil, fmt.Errorf("identity_queries endpoint %q limits: %w", endpoint.Name, err)
			}
			endpoint.Limits = limits
			reservation := netutil.FramedQueryConnectionBytes
			databaseEndpoint := endpoint.Kind == "sssd-nss" || endpoint.Kind == "nslcd"
			netgroupEndpoint := databaseEndpoint && netgroups.Enabled
			services := databaseEndpoint && databases.Services.Enabled
			hosts := databaseEndpoint && databases.Hosts.Enabled
			networks := databaseEndpoint && databases.Networks.Enabled
			automountEndpoint := endpoint.Kind == "sssd-autofs" && automount.Enabled
			sshUsers := endpoint.Kind == "sssd-ssh" && ssh.Users.Enabled
			sshHosts := endpoint.Kind == "sssd-ssh" && ssh.Hosts.Enabled
			sudoEndpoint := endpoint.Kind == "sssd-sudo" && sudo.Enabled
			subidEndpoint := endpoint.Kind == "sssd-nss" && subids.Enabled
			certificateEndpoint := endpoint.Kind == "sssd-nss" && certificates.Enabled
			winsEndpoint := endpoint.Kind == "winbind" && wins.Enabled
			if subidEndpoint && endpoint.Profile == "ubuntu2204-amd64" {
				if endpoint.Enabled {
					return nil, fmt.Errorf("identity_queries endpoint %q: Ubuntu 22.04 frozen packages have no native subordinate ID client pair", endpoint.Name)
				}
				subidEndpoint = false
			}
			if endpoint.Enabled && endpoint.Kind == "sssd-sudo" && !sudo.Enabled {
				return nil, fmt.Errorf("identity_queries endpoint %q requires an enabled sudo provider", endpoint.Name)
			}
			if endpoint.Enabled && endpoint.Kind == "sssd-ssh" && !sshUsers && !sshHosts {
				return nil, fmt.Errorf("identity_queries endpoint %q requires at least one enabled SSH provider", endpoint.Name)
			}
			if endpoint.Enabled && endpoint.Kind == "sssd-autofs" && !automount.Enabled {
				return nil, fmt.Errorf("identity_queries endpoint %q requires enabled automount provider", endpoint.Name)
			}
			enumeration := c.IdentityQueries.Enumeration.Enabled && (endpoint.Kind == "winbind" || databaseEndpoint || endpoint.Kind == "userdb")
			if enumeration {
				reservation = netutil.FramedQueryEnumerationConnectionBytes
			}
			if endpoint.Kind == "sssd-autofs" {
				reservation = netutil.FramedQueryAutofsConnectionBytes
			}
			if endpoint.Kind == "sssd-ssh" {
				reservation = netutil.FramedQuerySSHConnectionBytes
			}
			if endpoint.Kind == "sssd-sudo" {
				reservation = netutil.FramedQuerySudoConnectionBytes
			}
			if endpoint.Kind == "userdb" {
				reservation = netutil.UserDBConnectionBytes
			}
			if netgroupEndpoint {
				reservation += netutil.FramedQueryNetgroupWorkingBytes
			}
			if subidEndpoint {
				reservation += netutil.FramedQuerySubIDWorkingBytes
			}
			if certificateEndpoint {
				reservation += netutil.FramedQueryCertificateWorkingBytes
			}
			for _, enabled := range []bool{services, hosts, networks} {
				if enabled {
					reservation += netutil.FramedQueryDatabaseWorkingBytes
				}
			}
			if endpoint.Enabled && limits.MaxBytes < reservation {
				return nil, fmt.Errorf("identity_queries endpoint %q max_bytes must reserve at least %d bytes for its connection working set", endpoint.Name, reservation)
			}
			result = append(result, EffectiveQueryEndpoint{
				QueryEndpointConfig: endpoint, CodecAvailable: available,
				Enumeration: enumeration, Netgroups: netgroupEndpoint,
				Services: services, Hosts: hosts, Networks: networks, Automount: automountEndpoint,
				SSHUsers: sshUsers, SSHHosts: sshHosts, Sudo: sudoEndpoint, SubIDs: subidEndpoint, Certificates: certificateEndpoint, WINS: winsEndpoint, RuntimeGate: gate,
			})
		}
	}
	names, paths, activation := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, endpoint := range result {
		if !queryName.MatchString(endpoint.Name) || !queryProfile.MatchString(endpoint.Profile) {
			return nil, fmt.Errorf("identity_queries requires bounded ASCII endpoint names and explicit profile IDs")
		}
		if err := netutil.ValidateUnixSocketPath(endpoint.Path); err != nil {
			return nil, fmt.Errorf("identity_queries endpoint %q: %w", endpoint.Name, err)
		}
		mode, err := strconv.ParseUint(endpoint.Mode, 8, 12)
		if err != nil || len(endpoint.Mode) != 4 || endpoint.Mode[0] != '0' ||
			mode&^0o666 != 0 || mode&0o600 != 0o600 {
			return nil, fmt.Errorf("identity_queries endpoint %q mode must be a quoted octal read/write mode (0600 through 0666, no execute/special bits)", endpoint.Name)
		}
		for _, id := range []*int{endpoint.UID, endpoint.GID} {
			if id != nil && (*id < 0 || int64(*id) > 1<<31-1) {
				return nil, fmt.Errorf("identity_queries endpoint %q uid/gid must be between 0 and 2147483647", endpoint.Name)
			}
		}
		if names[endpoint.Name] || paths[endpoint.Path] {
			return nil, fmt.Errorf("identity_queries has duplicate name/path or a collision with the legacy listener: %q", endpoint.Name)
		}
		names[endpoint.Name], paths[endpoint.Path] = true, true
		if endpoint.ActivationName != "" {
			if !queryName.MatchString(endpoint.ActivationName) || activation[endpoint.ActivationName] ||
				endpoint.ActivationName == LegacyQueryEndpoint {
				return nil, fmt.Errorf("identity_queries endpoint %q activation_name must be unique and non-reserved", endpoint.Name)
			}
			activation[endpoint.ActivationName] = true
		}
	}
	return result, nil
}

// NativeWinbindEnabled reports an enabled native endpoint in Linux policy, not
// the legacy socket or the native codec's runtime availability.
func (c *Config) NativeWinbindEnabled() bool {
	return c.queryKindEnabled("winbind")
}

// SSSDNSSEnabled reports an enabled NSS endpoint in Linux policy, independently
// of database enablement or runtime codec availability.
func (c *Config) SSSDNSSEnabled() bool {
	return c.queryKindEnabled("sssd-nss")
}

// NSLCDEnabled reports an enabled nslcd endpoint in Linux policy without
// asserting that its profile tuple is supported on this host.
func (c *Config) NSLCDEnabled() bool {
	return c.queryKindEnabled("nslcd")
}

// UserDBEnabled reports an enabled userdb endpoint in Linux policy without
// validating its service name, profile tuple or runtime availability.
func (c *Config) UserDBEnabled() bool {
	return c.queryKindEnabled("userdb")
}

// ReadOnlyQueriesEnabled detects configured providers, not directory-read
// demand or runtime availability; sensitive-family access is checked separately.
func (c *Config) ReadOnlyQueriesEnabled() bool {
	return c.NativeWinbindEnabled() || c.SSSDNSSEnabled() || c.NSLCDEnabled() || c.UserDBEnabled() || c.SSSDAutofsEnabled() || c.SSSDSSHEnabled() || c.SSSDSudoEnabled() || c.InfoPipeEnabled()
}

func (c *Config) queryKindEnabled(kind string) bool {
	if c == nil || c.Profile() != LinuxWinbindProfile || c.IdentityQueries == nil {
		return false
	}
	for _, endpoint := range c.IdentityQueries.Endpoints {
		if endpoint.Enabled && endpoint.Kind == kind {
			return true
		}
	}
	return false
}

func (c *Config) cloneIdentityQueries() {
	if c.IdentityQueries == nil {
		return
	}
	cloned := *c.IdentityQueries
	cloned.Access = cloned.Access.clone()
	cloned.WINS.AllowedReverseNetworks = append([]string(nil), cloned.WINS.AllowedReverseNetworks...)
	cloned.Endpoints = append([]QueryEndpointConfig(nil), cloned.Endpoints...)
	for index := range cloned.Endpoints {
		cloned.Endpoints[index].UID = cloneValue(cloned.Endpoints[index].UID)
		cloned.Endpoints[index].GID = cloneValue(cloned.Endpoints[index].GID)
	}
	c.IdentityQueries = &cloned
}
