// Package config provides configuration management for the adbind service.
// It handles loading and validating configuration from YAML files.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"reflect"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/hostconfig"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"gopkg.in/yaml.v3"
)

const defaultKerberosKeytabPath = "/etc/krb5.keytab"

// Config represents the complete application configuration.
// It includes socket path, LDAP settings, and domain information.
type Config struct {
	ldapTrust             *ldaptransport.Trust
	ldapPageSizeDefaulted bool
	Runtime               RuntimeConfig          `yaml:"runtime"`
	Winbind               *WinbindConfig         `yaml:"winbind,omitempty"`
	IdentityQueries       *IdentityQueriesConfig `yaml:"identity_queries,omitempty" json:"identity_queries,omitempty"`
	Listeners             *ListenersConfig       `yaml:"listeners,omitempty"`
	LDAPProxy             *LDAPProxyConfig       `yaml:"ldap_proxy,omitempty"`
	Logging               *LoggingConfig         `yaml:"logging,omitempty"`
	AutomountSync         *AutomountSyncConfig   `yaml:"automount_sync,omitempty" json:"automount_sync,omitempty"`
	principalSelection    keytabutil.Selection
	SocketPath            string            `yaml:"socket_path"`
	ServiceLimits         netutil.Limits    `yaml:"service_limits"`
	CacheLimits           CacheLimitsConfig `yaml:"cache_limits"`
	HostIntegration       hostconfig.Policy `yaml:"host_integration"`

	ProtocolVersion int             `yaml:"protocol_version"` // Winbind protocol version (31-33, default 33)
	LDAP            LDAPConfig      `yaml:"ldap"`
	Domain          DomainConfig    `yaml:"domain"`
	DNSCache        DNSCacheConfig  `yaml:"dns_cache"`
	Kerberos        *KerberosConfig `yaml:"kerberos,omitempty"` // Optional: use GSSAPI authentication
}

// LDAPConfig holds LDAP server connection settings and credentials.
// Server and BaseDN are optional and auto-discovered from domain if not provided.
type LDAPConfig struct {
	Server           string `yaml:"server"` // Optional: auto-discovered via DNS SRV if not set
	BindDN           string `yaml:"bind_dn"`
	BindPassword     string `yaml:"bind_password"`
	BaseDN           string `yaml:"base_dn"`            // Optional: auto-generated from dns_domain if not set
	HomeDirBase      string `yaml:"home_dir_base_path"` // Optional: fallback base path for derived home directories (default /home)
	UseTLS           bool   `yaml:"use_tls"`
	Protection       string `yaml:"protection,omitempty"`
	TLSCAFile        string `yaml:"tls_ca_file"`
	TLSRevocation    string `yaml:"tls_revocation,omitempty"`
	DisableReadHedge bool   `yaml:"disable_read_hedge"`
	PageSize         int    `yaml:"page_size"` // Optional: LDAP paging size (default 1000)
}

type CacheLimitsConfig struct {
	DNSMaxEntries      int `yaml:"dns_max_entries"`
	DNSMaxBytes        int `yaml:"dns_max_bytes"`
	LDAPMaxEntries     int `yaml:"ldap_max_entries"`
	LDAPMaxBytes       int `yaml:"ldap_max_bytes"`
	LDAPMaxRecordBytes int `yaml:"ldap_max_record_bytes"`
	LDAPTTLSeconds     int `yaml:"ldap_ttl_seconds"`
	MaxWatchedDNs      int `yaml:"max_watched_dns"`
}

// KerberosConfig holds Kerberos/GSSAPI authentication settings.
// When configured, GSSAPI is used instead of simple bind.
type KerberosConfig struct {
	JoinIdentity      *keytabutil.JoinIdentity `yaml:"-" json:"-"`
	JoinIdentityFile  string                   `yaml:"join_identity_file,omitempty" json:"join_identity_file,omitempty"`
	CredentialBackend string                   `yaml:"credential_backend,omitempty"`
	Keytab            string                   `yaml:"keytab"`    // Path to MIT krb5 keytab file
	Principal         string                   `yaml:"principal"` // Client principal name
	// ServiceSPN overrides the default LDAP service principal name.
	// Example: ldap/host.example.com@EXAMPLE.COM
	ServiceSPN string `yaml:"service_spn,omitempty"`
	// KDCOverride forces all Kerberos requests to use this KDC.
	KDCOverride string `yaml:"kdc_override,omitempty"`
	// KrbtgtKDCOverride forces krbtgt/* TGS requests to use this KDC.
	KrbtgtKDCOverride string `yaml:"krbtgt_kdc_override,omitempty"`
}

// DNSCacheConfig holds settings for DNS caching.
type DNSCacheConfig struct {
	NegativeTTLMins   int    `yaml:"negative_ttl_mins"`    // Optional: negative cache TTL in minutes (default 60)
	DNSFallbackWaitMS int    `yaml:"dns_fallback_wait_ms"` // Optional: wait before fallback to all DC DNS servers (default 20)
	DNSFallback       string `yaml:"dns_fallback"`         // Optional: bootstrap DNS server IP when cache/resolv.conf are unusable
}

// DomainConfig holds Active Directory domain identification settings.
// DNSDomain is required - all other settings can be auto-discovered.
type DomainConfig struct {
	Name                  string `yaml:"name"`                     // Optional: defaults to uppercase dns_domain
	DNSDomain             string `yaml:"dns_domain"`               // Required: AD DNS domain (e.g., example.com)
	LocalSID              string `yaml:"local_sid"`                // Optional: fixed SID for local NetBIOS domain
	NetbiosName           string `yaml:"netbios_name"`             // Optional: override NetBIOS domain name
	TrustDomainRescanMins int    `yaml:"trust_domain_rescan_mins"` // Optional: rescan interval in minutes (default 60)
	DCRescanMins          int    `yaml:"dc_rescan_mins"`           // Optional: DC DNS re-lookup interval in minutes (default 60)
	SiteRescanMins        int    `yaml:"site_rescan_mins"`         // Optional: site refresh interval in minutes (default 1440)
	EnableCLDAP           bool   `yaml:"enable_cldap"`             // Optional: enable CLDAP site detection (default false)
	NameAuto              bool   `yaml:"-"`
}

// LoadConfig loads and parses configuration from a YAML file.
// It returns an error if the file cannot be read or parsed.
// Default values are set for optional fields (e.g., socket_path).
func LoadConfig(path string) (*Config, error) {
	config, err := LoadConfigPlan(path)
	if err != nil {
		return nil, err
	}
	if err := config.RequireSupportedRuntime(); err != nil {
		return nil, err
	}
	return config, nil
}

// LoadConfigPlan parses configuration without activating or requiring its runtime.
func LoadConfigPlan(path string) (*Config, error) {
	data, err := netutil.ReadRegularFile(path, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %v", err)
	}
	defer clear(data)
	return ParseConfigPlan(data)
}

// ParseConfigPlan validates a bounded snapshot without rereading its pathname.
// The caller retains ownership of the input bytes.
func ParseConfigPlan(data []byte) (*Config, error) {
	return parseConfigPlan(data, true, true)
}

// ParseOfflineConfigPlan never discovers a missing domain or reads credentials.
func ParseOfflineConfigPlan(data []byte) (*Config, error) {
	cfg, err := parseConfigPlan(data, false, false)
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ParseRuntimeConfigPlan reads the controlled join binding without network
// discovery. Offline planning must not use it.
func ParseRuntimeConfigPlan(data []byte) (*Config, error) {
	cfg, err := parseConfigPlan(data, false, true)
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseConfigPlan(data []byte, discoverDomain, resolveIdentity bool) (*Config, error) {
	if len(data) == 0 || len(data) > 1<<20 {
		return nil, errors.New("configuration snapshot must be nonempty and at most 1 MiB")
	}
	config := Config{LDAP: LDAPConfig{UseTLS: true}}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	err := decoder.Decode(&config)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file: invalid YAML or unknown fields")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("config file must contain one YAML document")
	}
	if err := validatePlanYAML(data, &config); err != nil {
		return nil, err
	}
	if err := config.validateProfile(); err != nil {
		return nil, err
	}
	if err := validateHostProfile(config.Profile()); err != nil {
		return nil, err
	}

	// Set defaults
	defaults := []struct {
		value    *int
		fallback int
	}{
		{&config.CacheLimits.DNSMaxEntries, 4096}, {&config.CacheLimits.DNSMaxBytes, 16 << 20},
		{&config.CacheLimits.LDAPMaxEntries, 10000}, {&config.CacheLimits.LDAPMaxBytes, 64 << 20},
		{&config.CacheLimits.LDAPMaxRecordBytes, 1 << 20}, {&config.CacheLimits.LDAPTTLSeconds, 300}, {&config.CacheLimits.MaxWatchedDNs, 4096},
	}
	for _, setting := range defaults {
		if *setting.value == 0 {
			*setting.value = setting.fallback
		}
	}
	if config.SocketPath == "" && config.WinbindEnabled() {
		config.SocketPath = "/run/samba/winbindd/pipe"
	}

	// Set default protocol version (33 = Samba 4.17+)
	if config.ProtocolVersion == 0 && (config.WinbindEnabled() || config.IsProxyProfile()) {
		config.ProtocolVersion = 33
	}

	// Default negative DNS cache TTL (60 minutes)
	if config.DNSCache.NegativeTTLMins <= 0 {
		config.DNSCache.NegativeTTLMins = 60
	}
	// Default DNS fallback wait before querying all DCs (20ms)
	if config.DNSCache.DNSFallbackWaitMS <= 0 {
		config.DNSCache.DNSFallbackWaitMS = 20
	}

	// Auto-detect DNS domain if not specified
	if config.Domain.DNSDomain == "" && !config.IsProxyProfile() && !config.HasLinuxRuntimeOptions() && discoverDomain {
		config.Domain.DNSDomain = detectDNSDomain()
	}
	if config.IsProxyProfile() || config.HasLinuxRuntimeOptions() {
		domain, err := dnsDomain(config.Domain.DNSDomain)
		if err != nil {
			return nil, err
		}
		config.Domain.DNSDomain = domain
	}

	// Auto-generate domain name from DNS domain if not set
	nameAuto := config.Domain.Name == ""
	if config.Domain.Name == "" && config.Domain.DNSDomain != "" {
		config.Domain.Name = strings.ToUpper(strings.Split(config.Domain.DNSDomain, ".")[0])
	}
	config.Domain.NameAuto = nameAuto

	// Auto-generate base DN from DNS domain if not set
	if config.LDAP.BaseDN == "" && config.Domain.DNSDomain != "" {
		config.LDAP.BaseDN = domainToBaseDN(config.Domain.DNSDomain)
	}

	// Default page size for LDAP paging
	if config.LDAP.PageSize == 0 {
		config.LDAP.PageSize = 1000
		config.ldapPageSizeDefaulted = true
	}

	// Default and normalize fallback home directory base path
	if config.WinbindEnabled() || config.ReadOnlyQueriesEnabled() {
		config.LDAP.HomeDirBase = normalizeHomeDirBasePath(config.LDAP.HomeDirBase)
	}

	// Default Kerberos settings when Kerberos is requested, or when no LDAP bind
	// credentials are provided (Kerberos becomes the implicit auth path).
	hasBindCreds := strings.TrimSpace(config.LDAP.BindDN) != "" && strings.TrimSpace(config.LDAP.BindPassword) != ""
	if config.Kerberos != nil || !hasBindCreds || config.IsProxyProfile() {
		if config.Kerberos == nil {
			config.Kerberos = &KerberosConfig{}
		}
		if config.IsProxyProfile() && config.Kerberos.CredentialBackend == "" {
			config.Kerberos.CredentialBackend = "keytab"
		}
		if strings.TrimSpace(config.Kerberos.Keytab) == "" && config.Profile() != WindowsProxyProfile {
			config.Kerberos.Keytab = defaultKerberosKeytabPath
		}
		if resolveIdentity {
			if err := config.resolveJoinIdentity(); err != nil {
				return nil, err
			}
		}
		if strings.TrimSpace(config.Kerberos.Principal) == "" && config.Profile() != WindowsProxyProfile {
			config.Kerberos.Principal = defaultMachinePrincipal(config.Domain.DNSDomain, config.Domain.Name)
			config.principalSelection = keytabutil.Selection{Principal: config.Kerberos.Principal, Source: "hostname"}
		}
	}

	// Default trust domain rescan interval (60 minutes)
	if config.Domain.TrustDomainRescanMins == 0 {
		config.Domain.TrustDomainRescanMins = 60
	}

	// Default DC DNS re-lookup interval (60 minutes)
	if config.Domain.DCRescanMins == 0 {
		config.Domain.DCRescanMins = 60
	}

	// Default site refresh interval (24 hours)
	if config.Domain.SiteRescanMins == 0 {
		config.Domain.SiteRescanMins = 24 * 60
	}

	if config.IsProxyProfile() || config.HasLinuxRuntimeOptions() {
		if err := config.ValidatePlan(); err != nil {
			return nil, err
		}
	}
	return &config, nil
}

// Validate checks if the configuration contains all required fields.
// It returns an error if any required field is missing or invalid.
// Only dns_domain is required; authentication via either bind credentials or Kerberos.
func (c *Config) Validate() error {
	return c.validate(true)
}

// ValidatePlan checks policy without requiring provisioned credential files.
func (c *Config) ValidatePlan() error {
	return c.validate(false)
}

func (c *Config) validate(checkFiles bool) error {
	if c == nil {
		return fmt.Errorf("configuration is required")
	}
	if err := c.validateProfile(); err != nil {
		return err
	}
	if checkFiles {
		if err := c.RequireCredentialBackend(); err != nil {
			return err
		}
	}
	if err := c.validateTLSRevocation(); err != nil {
		return err
	}
	if checkFiles {
		policy := ldaptransport.Policy{Protection: c.LDAP.Protection, CAFile: c.LDAP.TLSCAFile, Revocation: c.LDAP.TLSRevocation}
		if c.ldapTrust != nil {
			if !c.ldapTrust.Matches(policy) {
				return fmt.Errorf("LDAP trust snapshot does not match configuration policy")
			}
		} else {
			trust, err := ldaptransport.NewTrust(policy)
			if err != nil {
				return err
			}
			c.ldapTrust = trust
		}
	}
	if c.IsProxyProfile() || c.HasLinuxRuntimeOptions() {
		var err error
		if c.IsProxyProfile() {
			_, err = c.EffectiveWindowsSettings()
		} else {
			_, err = c.EffectiveLinuxSettings()
		}
		if err != nil {
			return err
		}
		if checkFiles && (c.IsProxyProfile() || c.LinuxLDAPProxyEnabled() || c.AutomountSyncEnabled() || c.ReadOnlyQueriesEnabled()) && (c.Kerberos == nil || strings.TrimSpace(c.Kerberos.Keytab) == "") {
			return fmt.Errorf("%s runtime validation requires a provisioned keytab path", c.Profile())
		}
	}
	if c.LDAP.PageSize < 0 || c.LDAP.PageSize > 10000 {
		return fmt.Errorf("ldap.page_size must be between 1 and 10000; zero selects the default")
	}
	if c.Kerberos != nil {
		for _, raw := range []string{c.Kerberos.KDCOverride, c.Kerberos.KrbtgtKDCOverride} {
			if raw == "" {
				continue
			}
			address := raw
			if !strings.Contains(address, "://") {
				address = "udp://" + address
			}
			endpoint, err := url.Parse(address)
			if err == nil {
				host := strings.ToLower(strings.TrimSuffix(endpoint.Hostname(), "."))
				ip := net.ParseIP(host)
				if (host == "localhost" || (ip != nil && ip.IsLoopback())) && (endpoint.Port() == "" || endpoint.Port() == "88") {
					return fmt.Errorf("Kerberos override cannot target the daemon localhost:88 proxy: bootstrap cycle")
				}
			}
		}
	}
	if err := c.HostIntegration.Validate(); err != nil {
		return err
	}
	cache := c.CacheLimits
	for _, value := range []int{cache.DNSMaxEntries, cache.DNSMaxBytes, cache.LDAPMaxEntries, cache.LDAPMaxBytes, cache.LDAPMaxRecordBytes, cache.LDAPTTLSeconds, cache.MaxWatchedDNs} {
		if value < 0 {
			return fmt.Errorf("cache_limits values must be non-negative; zero selects defaults")
		}
	}
	if cache.DNSMaxEntries > 1000000 || cache.LDAPMaxEntries > 1000000 || cache.MaxWatchedDNs > 100000 || cache.DNSMaxBytes > 1<<30 || cache.LDAPMaxBytes > 1<<30 || cache.LDAPTTLSeconds > 86400 {
		return fmt.Errorf("cache_limits exceeds supported maximum")
	}
	ldapBytes, recordBytes := cache.LDAPMaxBytes, cache.LDAPMaxRecordBytes
	if ldapBytes == 0 {
		ldapBytes = 64 << 20
	}
	if recordBytes == 0 {
		recordBytes = 1 << 20
	}
	if (cache.DNSMaxBytes != 0 && cache.DNSMaxBytes < 4096) || ldapBytes < 4096 || recordBytes < 1024 || recordBytes > ldapBytes {
		return fmt.Errorf("invalid cache_limits byte limits")
	}
	limits := c.ServiceLimits
	if limits.MaxConnections < 0 || limits.MaxWorkers < 0 || limits.MaxBytes < 0 || limits.IOTimeout < 0 || limits.RequestTimeout < 0 || limits.ShutdownTimeout < 0 {
		return fmt.Errorf("service_limits values must be non-negative; zero selects defaults")
	}
	if c.Domain.DNSDomain == "" {
		return fmt.Errorf("domain dns_domain is required")
	}

	// Check authentication: either bind credentials or Kerberos
	hasBindCreds := c.LDAP.BindDN != "" && c.LDAP.BindPassword != ""
	hasKerberos := c.Kerberos != nil && ((c.Kerberos.Keytab != "" && (c.Kerberos.Principal != "" || c.IsProxyProfile())) || (!checkFiles && c.IsProxyProfile()))

	if !hasBindCreds && !hasKerberos {
		return fmt.Errorf("either LDAP bind credentials or Kerberos configuration is required")
	}

	if checkFiles && hasKerberos {
		// Validate keytab file exists
		if _, err := os.Stat(c.Kerberos.Keytab); err != nil {
			return fmt.Errorf("keytab file not found: %v", err)
		}
	}

	// Validate protocol version range (31-33)
	if (c.WinbindEnabled() || c.IsProxyProfile()) && (c.ProtocolVersion < 31 || c.ProtocolVersion > 33) {
		return fmt.Errorf("protocol_version must be between 31 and 33 (got %d)", c.ProtocolVersion)
	}
	return nil
}

func (c *Config) Snapshot() *Config {
	if c == nil {
		return nil
	}
	copy := *c
	if c.Kerberos != nil {
		kerberos := *c.Kerberos
		if kerberos.JoinIdentity != nil {
			identity := *kerberos.JoinIdentity
			kerberos.JoinIdentity = &identity
		}
		copy.Kerberos = &kerberos
	}
	copy.Winbind = cloneValue(c.Winbind)
	copy.cloneIdentityQueries()
	if copy.Winbind != nil {
		copy.Winbind.Enabled = cloneValue(c.Winbind.Enabled)
	}
	copy.cloneWindows()
	copy.cloneAutomount()
	return &copy
}

func (c *Config) ValidateReload(next *Config) error {
	if c == nil || next == nil {
		return fmt.Errorf("reload requires two configuration snapshots")
	}
	if !reflect.DeepEqual(c.AutomountSync, next.AutomountSync) {
		return fmt.Errorf("restart required for automount_sync policy changes")
	}
	if c.CredentialBackend() != next.CredentialBackend() {
		return fmt.Errorf("restart required for machine credential backend changes")
	}
	if (c.IsProxyProfile() || c.HasLinuxRuntimeOptions()) && c.MachineIdentity() != next.MachineIdentity() {
		return fmt.Errorf("restart required for machine credential identity changes")
	}
	if c.Profile() == LinuxWinbindProfile && joinReloadIdentity(c) != joinReloadIdentity(next) {
		return fmt.Errorf("restart required for joined machine ownership changes")
	}
	previousStatic, nextStatic := *c.Snapshot(), *next.Snapshot()
	previousStatic.Kerberos, nextStatic.Kerberos = nil, nil
	previousStatic.ldapTrust, nextStatic.ldapTrust = nil, nil
	previousStatic.principalSelection, nextStatic.principalSelection = keytabutil.Selection{}, keytabutil.Selection{}
	previousStatic.LDAPProxy, nextStatic.LDAPProxy = nil, nil
	previousStatic.LDAP, nextStatic.LDAP = LDAPConfig{BaseDN: c.LDAP.BaseDN}, LDAPConfig{BaseDN: next.LDAP.BaseDN}
	previousStatic.ldapPageSizeDefaulted, nextStatic.ldapPageSizeDefaulted = false, false
	if !reflect.DeepEqual(previousStatic, nextStatic) {
		return fmt.Errorf("restart required for runtime, listeners, logging, socket, protocol, domain, base DN, discovery, DNS, limits or host-integration changes")
	}
	return next.Validate()
}

func joinReloadIdentity(c *Config) keytabutil.JoinIdentity {
	if c.Kerberos == nil || c.Kerberos.JoinIdentity == nil {
		return keytabutil.JoinIdentity{}
	}
	identity := *c.Kerberos.JoinIdentity
	identity.KVNO = 0
	return identity
}

// domainToBaseDN converts a DNS domain name to an LDAP base DN.
// Example: "example.com" -> "DC=example,DC=com"
func domainToBaseDN(domain string) string {
	parts := strings.Split(domain, ".")
	for i, part := range parts {
		parts[i] = "DC=" + part
	}
	return strings.Join(parts, ",")
}

// detectDNSDomain attempts to auto-detect the DNS domain name.
// It tries the following methods in order:
// 1. Extract domain from the hostname (e.g., "host.example.com" -> "example.com")
// 2. Reverse DNS lookup of the primary IPv4 address
// Returns empty string if detection fails.
func detectDNSDomain() string {
	// Method 1: Try to get domain from hostname
	if domain := getDomainFromHostname(); domain != "" {
		return domain
	}

	// Method 2: Try reverse DNS lookup of primary IPv4
	if domain := getDomainFromReverseDNS(); domain != "" {
		return domain
	}

	return ""
}

// getDomainFromHostname extracts the domain name from the system hostname.
// Returns empty string if the hostname is not fully qualified or detection fails.
func getDomainFromHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		return ""
	}

	// Check if hostname is FQDN (contains at least one dot)
	parts := strings.Split(hostname, ".")
	if len(parts) < 2 {
		return ""
	}

	// Return everything after the first component (e.g., "host.example.com" -> "example.com")
	return strings.Join(parts[1:], ".")
}

// getDomainFromReverseDNS attempts to get the domain name via reverse DNS lookup.
// It finds the primary IPv4 address and performs a reverse lookup.
// Returns empty string if detection fails.
func getDomainFromReverseDNS() string {
	// Get all network interfaces
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}

	// Find first non-loopback IPv4 address
	var primaryIP net.IP
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				primaryIP = ipnet.IP
				break
			}
		}
	}

	if primaryIP == nil {
		return ""
	}

	// Perform reverse DNS lookup using DNS service
	names, err := dns.LookupAddrCached(primaryIP.String())
	if err != nil || len(names) == 0 {
		return ""
	}

	// Extract domain from the first PTR record
	// PTR records end with a dot, so remove it
	fqdn := strings.TrimSuffix(names[0], ".")
	parts := strings.Split(fqdn, ".")
	if len(parts) < 2 {
		return ""
	}

	// Return everything after the first component
	return strings.Join(parts[1:], ".")
}

func defaultMachinePrincipal(dnsDomain string, domainName string) string {
	realm := strings.ToUpper(strings.TrimSpace(dnsDomain))
	if realm == "" {
		realm = strings.ToUpper(strings.TrimSpace(domainName))
	}
	if realm == "" {
		return ""
	}

	hostname, err := os.Hostname()
	if err != nil {
		return ""
	}
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return ""
	}

	short := strings.Split(hostname, ".")[0]
	short = strings.ToUpper(strings.TrimSpace(short))
	if short == "" {
		return ""
	}

	return short + "$@" + realm
}

func normalizeHomeDirBasePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return "/home"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = strings.TrimRight(path, "/")
	if path == "" {
		return "/"
	}
	return path
}
