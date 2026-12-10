package config

import (
	"errors"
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

	queryKindWinbind    = "winbind"
	queryKindUserDB     = "userdb"
	queryKindSSSDNSS    = "sssd-nss"
	queryKindSSSDAutofs = "sssd-autofs"
	queryKindSSSDSSH    = "sssd-ssh"
	queryKindSSSDSudo   = "sssd-sudo"
	queryKindNSLCD      = "nslcd"
	osLinux             = "linux"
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
		return nil, errors.New("identity query endpoints require linux_winbind")
	}
	features, err := c.resolveQueryFeatures()
	if err != nil {
		return nil, err
	}
	global := c.ServiceLimits.WithDefaults()
	result := make([]EffectiveQueryEndpoint, 0)
	if c.WinbindEnabled() {
		result = append(result, EffectiveQueryEndpoint{QueryEndpointConfig: QueryEndpointConfig{
			Name: LegacyQueryEndpoint, Enabled: true, Kind: queryKindWinbind, Path: c.SocketPath,
			Profile: LegacyQueryProfile, Mode: "0666", Limits: global,
		}, Legacy: true, CodecAvailable: true, Enumeration: true})
	}
	if c.IdentityQueries != nil {
		if len(c.IdentityQueries.Endpoints) > MaxQueryEndpoints {
			return nil, fmt.Errorf("identity_queries supports at most %d explicit endpoints", MaxQueryEndpoints)
		}
		for _, endpoint := range c.IdentityQueries.Endpoints {
			resolved, resolveErr := resolveQueryEndpoint(endpoint, global, features)
			if resolveErr != nil {
				return nil, resolveErr
			}
			result = append(result, resolved)
		}
	}
	// All resolution errors take precedence over topology errors, even on earlier endpoints.
	if topologyErr := validateQueryTopology(result); topologyErr != nil {
		return nil, topologyErr
	}
	return result, nil
}

type queryFeatures struct {
	enumeration, netgroups, services, hosts, networks bool
	automount, sshUsers, sshHosts, sudo, subIDs       bool
	certificates, wins                                bool
}

func (c *Config) resolveQueryFeatures() (queryFeatures, error) {
	if _, err := c.EffectiveQueryAccess(); err != nil {
		return queryFeatures{}, err
	}
	netgroups, err := c.EffectiveQueryNetgroups()
	if err != nil {
		return queryFeatures{}, err
	}
	databases, err := c.EffectiveQueryDatabases()
	if err != nil {
		return queryFeatures{}, err
	}
	automount, err := c.EffectiveQueryAutomount()
	if err != nil {
		return queryFeatures{}, err
	}
	ssh, err := c.EffectiveQuerySSH()
	if err != nil {
		return queryFeatures{}, err
	}
	sudo, err := c.EffectiveQuerySudo()
	if err != nil {
		return queryFeatures{}, err
	}
	subids, err := c.EffectiveQuerySubIDs()
	if err != nil {
		return queryFeatures{}, err
	}
	certificates, err := c.EffectiveQueryCertificates()
	if err != nil {
		return queryFeatures{}, err
	}
	wins, err := c.EffectiveQueryWINS()
	if err != nil {
		return queryFeatures{}, err
	}
	if _, infoPipeErr := c.EffectiveQueryInfoPipe(); infoPipeErr != nil {
		return queryFeatures{}, infoPipeErr
	}
	return queryFeatures{
		enumeration:  c.IdentityQueries != nil && c.IdentityQueries.Enumeration.Enabled,
		netgroups:    netgroups.Enabled,
		services:     databases.Services.Enabled,
		hosts:        databases.Hosts.Enabled,
		networks:     databases.Networks.Enabled,
		automount:    automount.Enabled,
		sshUsers:     ssh.Users.Enabled,
		sshHosts:     ssh.Hosts.Enabled,
		sudo:         sudo.Enabled,
		subIDs:       subids.Enabled,
		certificates: certificates.Enabled,
		wins:         wins.Enabled,
	}, nil
}

func resolveQueryEndpoint(endpoint QueryEndpointConfig, global netutil.Limits, features queryFeatures) (EffectiveQueryEndpoint, error) {
	if endpoint.Name == LegacyQueryEndpoint || endpoint.Profile == LegacyQueryProfile {
		return EffectiveQueryEndpoint{}, errors.New("identity_queries: legacy endpoint/profile is reserved for socket_path/protocol_version")
	}
	if endpoint.Kind == queryKindUserDB {
		if endpoint.Service == "" {
			endpoint.Service = protocol.UserDBService
		}
		if !protocol.UserDBValidService(endpoint.Service) || filepath.Base(endpoint.Path) != endpoint.Service {
			return EffectiveQueryEndpoint{}, fmt.Errorf("identity_queries endpoint %q: userdb requires an owned io.adbind service matching its socket basename", endpoint.Name)
		}
	}
	gate, err := queryEndpointRuntimeGate(endpoint)
	if err != nil {
		return EffectiveQueryEndpoint{}, err
	}
	if endpoint.Kind != queryKindUserDB && endpoint.Service != "" {
		return EffectiveQueryEndpoint{}, fmt.Errorf("identity_queries endpoint %q: service is only defined for userdb providers", endpoint.Name)
	}
	endpoint.UID, endpoint.GID = cloneValue(endpoint.UID), cloneValue(endpoint.GID)
	if endpoint.Mode == "" {
		endpoint.Mode = "0666"
	}
	limits, err := netutil.ChildLimits(global, endpoint.Limits)
	if err != nil {
		return EffectiveQueryEndpoint{}, fmt.Errorf("identity_queries endpoint %q limits: %w", endpoint.Name, err)
	}
	endpoint.Limits = limits
	resolved := features.forEndpoint(endpoint)
	resolved.RuntimeGate, resolved.CodecAvailable = gate, gate == ""
	if admissionErr := validateQueryAdmission(&resolved); admissionErr != nil {
		return EffectiveQueryEndpoint{}, admissionErr
	}
	return resolved, nil
}

func queryEndpointRuntimeGate(endpoint QueryEndpointConfig) (string, error) {
	var family string
	var profileErr error
	switch endpoint.Kind {
	case queryKindWinbind:
		family = "native winbind"
		_, profileErr = protocol.NativeWinbindProfileByID(endpoint.Profile)
	case queryKindSSSDNSS, queryKindSSSDAutofs, queryKindSSSDSSH, queryKindSSSDSudo:
		family = "SSSD"
		_, profileErr = protocol.SSSDProfileByID(endpoint.Profile)
	case queryKindNSLCD:
		family = queryKindNSLCD
		_, profileErr = protocol.NSLCDProfileByID(endpoint.Profile)
	case queryKindUserDB:
		family = queryKindUserDB
		_, profileErr = protocol.UserDBProfileByID(endpoint.Profile)
	default:
		return "", fmt.Errorf("identity_queries endpoint %q: kind must be winbind, sssd-nss, sssd-autofs, sssd-ssh, sssd-sudo, nslcd or userdb (no authentication/private sockets)", endpoint.Name)
	}
	return queryProfileGate(family, profileErr == nil), nil
}

func queryProfileGate(family string, knownProfile bool) string {
	if !knownProfile {
		return "unknown " + family + " profile; select an exact frozen tuple ID"
	}
	if runtime.GOOS != osLinux || runtime.GOARCH != "amd64" {
		return family + " server is qualified only on Linux amd64"
	}
	return ""
}

func (f queryFeatures) forEndpoint(endpoint QueryEndpointConfig) EffectiveQueryEndpoint {
	database := endpoint.Kind == queryKindSSSDNSS || endpoint.Kind == queryKindNSLCD
	return EffectiveQueryEndpoint{
		QueryEndpointConfig: endpoint,
		Enumeration:         f.enumeration && (endpoint.Kind == queryKindWinbind || database || endpoint.Kind == queryKindUserDB),
		Netgroups:           database && f.netgroups,
		Services:            database && f.services,
		Hosts:               database && f.hosts,
		Networks:            database && f.networks,
		Automount:           endpoint.Kind == queryKindSSSDAutofs && f.automount,
		SSHUsers:            endpoint.Kind == queryKindSSSDSSH && f.sshUsers,
		SSHHosts:            endpoint.Kind == queryKindSSSDSSH && f.sshHosts,
		Sudo:                endpoint.Kind == queryKindSSSDSudo && f.sudo,
		SubIDs:              endpoint.Kind == queryKindSSSDNSS && f.subIDs,
		Certificates:        endpoint.Kind == queryKindSSSDNSS && f.certificates,
		WINS:                endpoint.Kind == queryKindWinbind && f.wins,
	}
}

func validateQueryAdmission(endpoint *EffectiveQueryEndpoint) error {
	legacySubIDs := endpoint.SubIDs && endpoint.Profile == "ubuntu2204-amd64"
	if !endpoint.Enabled {
		endpoint.SubIDs = endpoint.SubIDs && !legacySubIDs
		return nil
	}
	switch {
	case legacySubIDs:
		return fmt.Errorf("identity_queries endpoint %q: Ubuntu 22.04 frozen packages have no native subordinate ID client pair", endpoint.Name)
	case endpoint.Kind == queryKindSSSDSudo && !endpoint.Sudo:
		return fmt.Errorf("identity_queries endpoint %q requires an enabled sudo provider", endpoint.Name)
	case endpoint.Kind == queryKindSSSDSSH && !endpoint.SSHUsers && !endpoint.SSHHosts:
		return fmt.Errorf("identity_queries endpoint %q requires at least one enabled SSH provider", endpoint.Name)
	case endpoint.Kind == queryKindSSSDAutofs && !endpoint.Automount:
		return fmt.Errorf("identity_queries endpoint %q requires enabled automount provider", endpoint.Name)
	}
	reservation := queryConnectionReservation(endpoint)
	if endpoint.Limits.MaxBytes < reservation {
		return fmt.Errorf("identity_queries endpoint %q max_bytes must reserve at least %d bytes for its connection working set", endpoint.Name, reservation)
	}
	return nil
}

func queryConnectionReservation(endpoint *EffectiveQueryEndpoint) int64 {
	reservation := netutil.FramedQueryConnectionBytes
	switch {
	case endpoint.Kind == queryKindSSSDAutofs:
		reservation = netutil.FramedQueryAutofsConnectionBytes
	case endpoint.Kind == queryKindSSSDSSH:
		reservation = netutil.FramedQuerySSHConnectionBytes
	case endpoint.Kind == queryKindSSSDSudo:
		reservation = netutil.FramedQuerySudoConnectionBytes
	case endpoint.Kind == queryKindUserDB:
		reservation = netutil.UserDBConnectionBytes
	case endpoint.Enumeration:
		reservation = netutil.FramedQueryEnumerationConnectionBytes
	}
	for _, workload := range []struct {
		enabled bool
		bytes   int64
	}{
		{endpoint.Netgroups, netutil.FramedQueryNetgroupWorkingBytes},
		{endpoint.SubIDs, netutil.FramedQuerySubIDWorkingBytes},
		{endpoint.Certificates, netutil.FramedQueryCertificateWorkingBytes},
		{endpoint.Services, netutil.FramedQueryDatabaseWorkingBytes},
		{endpoint.Hosts, netutil.FramedQueryDatabaseWorkingBytes},
		{endpoint.Networks, netutil.FramedQueryDatabaseWorkingBytes},
	} {
		if workload.enabled {
			reservation += workload.bytes
		}
	}
	return reservation
}

func validateQueryTopology(endpoints []EffectiveQueryEndpoint) error {
	names, paths, activation := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, endpoint := range endpoints {
		if err := validateQuerySocket(endpoint.QueryEndpointConfig); err != nil {
			return err
		}
		if names[endpoint.Name] || paths[endpoint.Path] {
			return fmt.Errorf("identity_queries has duplicate name/path or a collision with the legacy listener: %q", endpoint.Name)
		}
		names[endpoint.Name], paths[endpoint.Path] = true, true
		name := endpoint.ActivationName
		if name == "" {
			continue
		}
		if !queryName.MatchString(name) || activation[name] || name == LegacyQueryEndpoint {
			return fmt.Errorf("identity_queries endpoint %q activation_name must be unique and non-reserved", endpoint.Name)
		}
		activation[name] = true
	}
	return nil
}

func validateQuerySocket(endpoint QueryEndpointConfig) error {
	if !queryName.MatchString(endpoint.Name) || !queryProfile.MatchString(endpoint.Profile) {
		return errors.New("identity_queries requires bounded ASCII endpoint names and explicit profile IDs")
	}
	if err := netutil.ValidateUnixSocketPath(endpoint.Path); err != nil {
		return fmt.Errorf("identity_queries endpoint %q: %w", endpoint.Name, err)
	}
	mode, err := strconv.ParseUint(endpoint.Mode, 8, 12)
	if err != nil || len(endpoint.Mode) != 4 || endpoint.Mode[0] != '0' ||
		mode&^0o666 != 0 || mode&0o600 != 0o600 {
		return fmt.Errorf("identity_queries endpoint %q mode must be a quoted octal read/write mode (0600 through 0666, no execute/special bits)", endpoint.Name)
	}
	for _, id := range []*int{endpoint.UID, endpoint.GID} {
		if id != nil && (*id < 0 || int64(*id) > 1<<31-1) {
			return fmt.Errorf("identity_queries endpoint %q uid/gid must be between 0 and 2147483647", endpoint.Name)
		}
	}
	return nil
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
