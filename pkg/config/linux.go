package config

import (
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
		(c.Winbind == nil || valueOr(c.Winbind.Enabled, true))
}

// LinuxLDAPProxyEnabled requires explicit LDAP listener enablement in Linux
// policy; omitted listener settings do not opt into the proxy.
func (c *Config) LinuxLDAPProxyEnabled() bool {
	return c != nil && c.Profile() == LinuxWinbindProfile && c.Listeners != nil &&
		c.Listeners.LDAP != nil && valueOr(c.Listeners.LDAP.Enabled, false)
}

// HasLinuxRuntimeOptions detects policy requiring the shared Linux owner.
// Most optional blocks count by presence, even when their features are disabled.
func (c *Config) HasLinuxRuntimeOptions() bool {
	return c != nil && c.Profile() == LinuxWinbindProfile &&
		(c.Winbind != nil || c.IdentityQueries != nil || c.Listeners != nil || c.LDAPProxy != nil || c.Logging != nil || c.AutomountSyncEnabled())
}

// EffectiveLinuxSettings validates and assembles Linux policy metadata without
// starting listeners, installing host integration or contacting the directory.
func (c *Config) EffectiveLinuxSettings() (LinuxSettings, error) {
	if c == nil || c.Profile() != LinuxWinbindProfile {
		return LinuxSettings{}, fmt.Errorf("Linux settings require runtime.profile: linux_winbind (the Linux default)")
	}
	settings, err := c.EffectiveProxySettings()
	if err != nil {
		return LinuxSettings{}, err
	}
	automount, err := c.EffectiveAutomountSync()
	if err != nil {
		return LinuxSettings{}, err
	}
	queries, err := c.EffectiveQueryEndpoints()
	if err != nil {
		return LinuxSettings{}, err
	}
	access, err := c.EffectiveQueryAccess()
	if err != nil {
		return LinuxSettings{}, err
	}
	netgroups, err := c.EffectiveQueryNetgroups()
	if err != nil {
		return LinuxSettings{}, err
	}
	databases, err := c.EffectiveQueryDatabases()
	if err != nil {
		return LinuxSettings{}, err
	}
	queryAutomount, err := c.EffectiveQueryAutomount()
	if err != nil {
		return LinuxSettings{}, err
	}
	querySSH, err := c.EffectiveQuerySSH()
	if err != nil {
		return LinuxSettings{}, err
	}
	querySudo, err := c.EffectiveQuerySudo()
	if err != nil {
		return LinuxSettings{}, err
	}
	querySubIDs, err := c.EffectiveQuerySubIDs()
	if err != nil {
		return LinuxSettings{}, err
	}
	queryCertificates, err := c.EffectiveQueryCertificates()
	if err != nil {
		return LinuxSettings{}, err
	}
	queryWINS, err := c.EffectiveQueryWINS()
	if err != nil {
		return LinuxSettings{}, err
	}
	infopipe, err := c.EffectiveQueryInfoPipe()
	if err != nil {
		return LinuxSettings{}, err
	}
	if c.LDAP.Server != "" {
		if _, err := ldaptransport.Endpoint(c.LDAP.Server); err != nil {
			return LinuxSettings{}, fmt.Errorf("ldap.server: %w", err)
		}
	}
	if c.Kerberos != nil {
		for _, override := range []struct{ name, value string }{
			{"kerberos.kdc_override", c.Kerberos.KDCOverride},
			{"kerberos.krbtgt_kdc_override", c.Kerberos.KrbtgtKDCOverride},
		} {
			if err := validateLinuxKDCOverride(override.value); err != nil {
				return LinuxSettings{}, fmt.Errorf("%s: %w", override.name, err)
			}
		}
	}
	result := LinuxSettings{
		WinbindEnabled: c.WinbindEnabled(), SocketPath: c.SocketPath,
		IdentityQueries: queries, QueryAccess: access, Netgroups: netgroups, Databases: databases,
		ProtocolVersion: c.ProtocolVersion, Proxy: settings, Domain: c.Domain, DNSCache: c.DNSCache,
		LDAP: LinuxLDAPSettings{
			Server: c.LDAP.Server, BaseDN: c.LDAP.BaseDN, HomeDirBase: c.LDAP.HomeDirBase,
			UseTLS: c.LDAP.UseTLS, Protection: defaultString(c.LDAP.Protection, "tls"),
			TLSCAFile: c.LDAP.TLSCAFile, TLSRevocation: defaultString(c.LDAP.TLSRevocation, "none"),
			DisableReadHedge: c.LDAP.DisableReadHedge, PageSize: c.LDAP.PageSize,
		},
	}
	if c.Kerberos != nil {
		result.Kerberos = LinuxKerberosSettings{
			ServiceSPN:  c.Kerberos.ServiceSPN,
			KDCOverride: c.Kerberos.KDCOverride, KrbtgtKDCOverride: c.Kerberos.KrbtgtKDCOverride,
		}
	}
	if automount.Enabled {
		result.AutomountSync = &automount
	}
	if queryAutomount.Enabled {
		result.QueryAutomount = &queryAutomount
	}
	if querySSH.Users.Enabled || querySSH.Hosts.Enabled {
		result.QuerySSH = &querySSH
	}
	if querySudo.Enabled {
		result.QuerySudo = &querySudo
	}
	if querySubIDs.Enabled {
		result.QuerySubIDs = &querySubIDs
	}
	if queryCertificates.Enabled {
		result.QueryCertificates = &queryCertificates
	}
	if queryWINS.Enabled {
		result.QueryWINS = &queryWINS
	}
	if infopipe.Enabled {
		result.InfoPipe = &infopipe
	}
	return result, nil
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
		return fmt.Errorf("requires a host and optional port, or a tcp/udp URL without credentials, path, query or fragment")
	}
	if port := endpoint.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return fmt.Errorf("port must be 1-65535")
		}
	}
	return nil
}
