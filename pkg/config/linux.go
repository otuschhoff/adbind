package config

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

// WinbindConfig preserves the legacy default-on behavior when Enabled is nil.
type WinbindConfig struct {
	Enabled *bool `yaml:"enabled"`
}

// LinuxSettings is runtime planning metadata; nil optional query/synchronization
// policies indicate disabled features rather than initialized workers.
type LinuxSettings struct {
	WinbindEnabled    bool                     `json:"winbind_enabled"`
	SocketPath        string                   `json:"socket_path"`
	ProtocolVersion   int                      `json:"protocol_version"`
	Proxy             ProxySettings            `json:"proxy"`
	LDAP              LinuxLDAPSettings        `json:"ldap"`
	Kerberos          LinuxKerberosSettings    `json:"kerberos"`
	Domain            DomainConfig             `json:"domain"`
	DNSCache          DNSCacheConfig           `json:"dns_cache"`
	AutomountSync     *EffectiveAutomountSync  `json:"automount_sync,omitempty"`
	IdentityQueries   []EffectiveQueryEndpoint `json:"identity_queries"`
	QueryAccess       QueryAccessConfig        `json:"query_access"`
	Netgroups         QueryNetgroupsConfig     `json:"netgroups"`
	Databases         QueryDatabasesConfig     `json:"databases"`
	QueryAutomount    *QueryAutomountConfig    `json:"query_automount,omitempty"`
	QuerySSH          *QuerySSHConfig          `json:"query_ssh,omitempty"`
	QuerySudo         *QueryDatabaseConfig     `json:"query_sudo,omitempty"`
	QuerySubIDs       *QueryDatabaseConfig     `json:"query_subids,omitempty"`
	QueryCertificates *QueryDatabaseConfig     `json:"query_certificates,omitempty"`
	QueryWINS         *QueryWINSConfig         `json:"query_wins,omitempty"`
	InfoPipe          *QueryInfoPipeConfig     `json:"infopipe,omitempty"`
}

// LinuxLDAPSettings contains endpoint, paging and protection policy without
// LDAP bind credentials or an authenticated connection.
type LinuxLDAPSettings struct {
	Server           string `json:"server"`
	BaseDN           string `json:"base_dn"`
	HomeDirBase      string `json:"home_dir_base_path"`
	UseTLS           bool   `json:"use_tls"`
	Protection       string `json:"protection"`
	TLSCAFile        string `json:"tls_ca_file"`
	TLSRevocation    string `json:"tls_revocation"`
	DisableReadHedge bool   `json:"disable_read_hedge"`
	PageSize         int    `json:"page_size"`
}

// LinuxKerberosSettings carries ticket-target overrides, not keytab or session-key material.
type LinuxKerberosSettings struct {
	ServiceSPN        string `json:"service_spn"`
	KDCOverride       string `json:"kdc_override"`
	KrbtgtKDCOverride string `json:"krbtgt_kdc_override"`
}

// WinbindEnabled defaults to true only for nonnil Linux-profile configurations;
// it does not check host runtime support.
func (c *Config) WinbindEnabled() bool {
	return c != nil && c.Profile() == LinuxWinbindProfile &&
		(c.Winbind == nil || c.Winbind.Enabled == nil || *c.Winbind.Enabled)
}

// LinuxLDAPProxyEnabled requires explicit LDAP listener enablement in Linux
// policy; omitted listener settings do not opt into the proxy.
func (c *Config) LinuxLDAPProxyEnabled() bool {
	return c != nil && c.Profile() == LinuxWinbindProfile && c.Listeners != nil &&
		c.Listeners.LDAP != nil && c.Listeners.LDAP.Enabled != nil && *c.Listeners.LDAP.Enabled
}

// HasLinuxRuntimeOptions detects policy requiring the shared Linux owner.
// Most optional blocks count by presence, even when their features are disabled.
func (c *Config) HasLinuxRuntimeOptions() bool {
	return c != nil && c.Profile() == LinuxWinbindProfile &&
		(c.Winbind != nil || c.IdentityQueries != nil || c.Listeners != nil || c.LDAPProxy != nil || c.Logging != nil || c.AutomountSyncEnabled())
}

// EffectiveLinuxSettings validates and assembles Linux policy metadata without
// starting listeners, installing host integration or contacting the directory.
// It returns zero settings on the first validation error.
func (c *Config) EffectiveLinuxSettings() (LinuxSettings, error) {
	if c == nil || c.Profile() != LinuxWinbindProfile {
		return LinuxSettings{}, errors.New("runtime.profile must be linux_winbind for Linux settings (the Linux default)")
	}
	proxy, err := c.EffectiveProxySettings()
	if err != nil {
		return LinuxSettings{}, err
	}
	automount, err := c.EffectiveAutomountSync()
	if err != nil {
		return LinuxSettings{}, err
	}
	result := LinuxSettings{Proxy: proxy}
	if queryErr := c.resolveLinuxQueries(&result); queryErr != nil {
		return LinuxSettings{}, queryErr
	}
	if queryErr := c.resolveOptionalLinuxQueries(&result); queryErr != nil {
		return LinuxSettings{}, queryErr
	}
	kerberos, err := c.linuxDirectoryTargets()
	if err != nil {
		return LinuxSettings{}, err
	}

	result.WinbindEnabled = c.WinbindEnabled()
	result.SocketPath = c.SocketPath
	result.ProtocolVersion = c.ProtocolVersion
	result.Domain = c.Domain
	result.DNSCache = c.DNSCache
	result.Kerberos = kerberos
	result.LDAP = LinuxLDAPSettings{
		Server: c.LDAP.Server, BaseDN: c.LDAP.BaseDN, HomeDirBase: c.LDAP.HomeDirBase,
		UseTLS: c.LDAP.UseTLS, Protection: defaultString(c.LDAP.Protection, "tls"),
		TLSCAFile: c.LDAP.TLSCAFile, TLSRevocation: defaultString(c.LDAP.TLSRevocation, "none"),
		DisableReadHedge: c.LDAP.DisableReadHedge, PageSize: c.LDAP.PageSize,
	}
	if automount.Enabled {
		result.AutomountSync = &automount
	}
	return result, nil
}

func (c *Config) resolveLinuxQueries(result *LinuxSettings) error {
	queries, err := c.EffectiveQueryEndpoints()
	if err != nil {
		return err
	}
	access, err := c.EffectiveQueryAccess()
	if err != nil {
		return err
	}
	netgroups, err := c.EffectiveQueryNetgroups()
	if err != nil {
		return err
	}
	databases, err := c.EffectiveQueryDatabases()
	if err != nil {
		return err
	}
	result.IdentityQueries = queries
	result.QueryAccess = access
	result.Netgroups = netgroups
	result.Databases = databases
	return nil
}

func (c *Config) resolveOptionalLinuxQueries(result *LinuxSettings) error {
	queryAutomount, err := c.EffectiveQueryAutomount()
	if err != nil {
		return err
	}
	if queryAutomount.Enabled {
		result.QueryAutomount = &queryAutomount
	}
	querySSH, err := c.EffectiveQuerySSH()
	if err != nil {
		return err
	}
	if querySSH.Users.Enabled || querySSH.Hosts.Enabled {
		result.QuerySSH = &querySSH
	}
	querySudo, err := c.EffectiveQuerySudo()
	if err != nil {
		return err
	}
	if querySudo.Enabled {
		result.QuerySudo = &querySudo
	}
	querySubIDs, err := c.EffectiveQuerySubIDs()
	if err != nil {
		return err
	}
	if querySubIDs.Enabled {
		result.QuerySubIDs = &querySubIDs
	}
	queryCertificates, err := c.EffectiveQueryCertificates()
	if err != nil {
		return err
	}
	if queryCertificates.Enabled {
		result.QueryCertificates = &queryCertificates
	}
	queryWINS, err := c.EffectiveQueryWINS()
	if err != nil {
		return err
	}
	if queryWINS.Enabled {
		result.QueryWINS = &queryWINS
	}
	infopipe, err := c.EffectiveQueryInfoPipe()
	if err != nil {
		return err
	}
	if infopipe.Enabled {
		result.InfoPipe = &infopipe
	}
	return nil
}

func (c *Config) linuxDirectoryTargets() (LinuxKerberosSettings, error) {
	if c.LDAP.Server != "" {
		if _, err := ldaptransport.Endpoint(c.LDAP.Server); err != nil {
			return LinuxKerberosSettings{}, fmt.Errorf("ldap.server: %w", err)
		}
	}
	if c.Kerberos == nil {
		return LinuxKerberosSettings{}, nil
	}
	if err := validateLinuxKDCOverride(c.Kerberos.KDCOverride); err != nil {
		return LinuxKerberosSettings{}, fmt.Errorf("kerberos.kdc_override: %w", err)
	}
	if err := validateLinuxKDCOverride(c.Kerberos.KrbtgtKDCOverride); err != nil {
		return LinuxKerberosSettings{}, fmt.Errorf("kerberos.krbtgt_kdc_override: %w", err)
	}
	return LinuxKerberosSettings{
		ServiceSPN:        c.Kerberos.ServiceSPN,
		KDCOverride:       c.Kerberos.KDCOverride,
		KrbtgtKDCOverride: c.Kerberos.KrbtgtKDCOverride,
	}, nil
}

func validateLinuxKDCOverride(raw string) error {
	if raw == "" {
		return nil
	}
	if !strings.Contains(raw, "://") {
		raw = "udp://" + raw
	}
	endpoint, err := url.Parse(raw)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		endpoint.Path != "" || (endpoint.Scheme != "udp" && endpoint.Scheme != "tcp") {
		return errors.New("requires a host and optional port, or a tcp/udp URL without credentials, path, query or fragment")
	}
	if port := endpoint.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > maxTCPUDPPort {
			return errors.New("port must be 1-65535")
		}
	}
	return nil
}
