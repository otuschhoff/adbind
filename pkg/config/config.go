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
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/internal/homepath"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/hostconfig"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	defaultKerberosKeytabPath = "/etc/krb5.keytab"
	maxConfigFileBytes        = 1 << 20
	defaultLDAPPageSize       = 1000
	defaultProtocolVersion    = 33
	defaultNegativeTTLMins    = 60
	defaultDNSFallbackWaitMS  = 20
)

// Config represents the complete application configuration.
// It includes socket path, LDAP settings, and domain information.
type Config struct {
	warnf func(string, ...any)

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

// CacheLimitsConfig bounds DNS/LDAP caches and watch registration; zero values
// select defaults, while negative or unsupported limits fail validation.
type CacheLimitsConfig struct {
	DNSMaxEntries      int `yaml:"dns_max_entries"`
	DNSMaxBytes        int `yaml:"dns_max_bytes"`
	LDAPMaxEntries     int `yaml:"ldap_max_entries"`
	LDAPMaxBytes       int `yaml:"ldap_max_bytes"`
	LDAPMaxRecordBytes int `yaml:"ldap_max_record_bytes"`
	LDAPTTLSeconds     int `yaml:"ldap_ttl_seconds"`
	WatchedDNLimit     int `yaml:"max_watched_dns" json:"MaxWatchedDNs"`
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
func LoadConfig(appLogger *logging.Logger, path string) (*Config, error) {
	config, err := LoadConfigPlan(appLogger, path)
	if err != nil {
		return nil, err
	}
	if err := config.RequireSupportedRuntime(); err != nil {
		return nil, err
	}
	return config, nil
}

// LoadConfigPlan parses configuration without activating or requiring its runtime.
// Filesystem read errors retain their causes for [errors.Is] and [errors.As].
func LoadConfigPlan(appLogger *logging.Logger, path string) (*Config, error) {
	data, err := netutil.ReadRegularFile(path, maxConfigFileBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}
	defer clear(data)
	return ParseConfigPlan(appLogger, data)
}

// ParseConfigPlan validates a bounded snapshot without rereading its pathname.
// The caller retains ownership of the input bytes.
func ParseConfigPlan(appLogger *logging.Logger, data []byte) (*Config, error) {
	return parseConfigPlan(appLogger, data, true, true)
}

// ParseOfflineConfigPlan never discovers a missing domain or reads credentials.
func ParseOfflineConfigPlan(appLogger *logging.Logger, data []byte) (*Config, error) {
	cfg, err := parseConfigPlan(appLogger, data, false, false)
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
func ParseRuntimeConfigPlan(appLogger *logging.Logger, data []byte) (*Config, error) {
	cfg, err := parseConfigPlan(appLogger, data, false, true)
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseConfigPlan(appLogger *logging.Logger, data []byte, discoverDomain, resolveIdentity bool) (*Config, error) {
	if len(data) == 0 || len(data) > maxConfigFileBytes {
		return nil, errors.New("configuration snapshot must be nonempty and at most 1 MiB")
	}
	config := Config{LDAP: LDAPConfig{UseTLS: true}}
	if appLogger != nil {
		config.warnf = appLogger.Warnf
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	err := decoder.Decode(&config)
	if err != nil {
		return nil, errors.New("failed to parse config file: invalid YAML or unknown fields")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("config file must contain one YAML document")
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
	if err := config.applyPlanDefaults(appLogger, discoverDomain, resolveIdentity); err != nil {
		return nil, err
	}
	if config.IsProxyProfile() || config.HasLinuxRuntimeOptions() {
		if err := config.ValidatePlan(); err != nil {
			return nil, err
		}
	}
	return &config, nil
}

func (c *Config) applyPlanDefaults(logger *logging.Logger, discoverDomain, resolveIdentity bool) error {
	c.applyCommonDefaults()
	if err := c.applyDomainDefaults(logger, discoverDomain); err != nil {
		return err
	}
	if c.LDAP.PageSize == 0 {
		c.LDAP.PageSize = defaultLDAPPageSize
		c.ldapPageSizeDefaulted = true
	}
	if c.WinbindEnabled() || c.ReadOnlyQueriesEnabled() {
		c.LDAP.HomeDirBase = homepath.NormalizeBase(c.LDAP.HomeDirBase)
	}
	if err := c.applyKerberosDefaults(resolveIdentity); err != nil {
		return err
	}
	c.applyRescanDefaults()
	return nil
}

func (c *Config) applyCommonDefaults() {
	c.CacheLimits = c.CacheLimits.withDefaults()
	if c.SocketPath == "" && c.WinbindEnabled() {
		c.SocketPath = "/run/samba/winbindd/pipe"
	}
	if c.ProtocolVersion == 0 && (c.WinbindEnabled() || c.IsProxyProfile()) {
		c.ProtocolVersion = defaultProtocolVersion
	}
	if c.DNSCache.NegativeTTLMins <= 0 {
		c.DNSCache.NegativeTTLMins = defaultNegativeTTLMins
	}
	if c.DNSCache.DNSFallbackWaitMS <= 0 {
		c.DNSCache.DNSFallbackWaitMS = defaultDNSFallbackWaitMS
	}
}

func (c *Config) applyDomainDefaults(logger *logging.Logger, discoverDomain bool) error {
	if c.Domain.DNSDomain == "" && !c.IsProxyProfile() && !c.HasLinuxRuntimeOptions() && discoverDomain {
		c.Domain.DNSDomain = detectDNSDomain(logger)
	}
	if c.IsProxyProfile() || c.HasLinuxRuntimeOptions() {
		domain, err := dnsDomain(c.Domain.DNSDomain)
		if err != nil {
			return err
		}
		c.Domain.DNSDomain = domain
	}
	nameAuto := c.Domain.Name == ""
	if c.Domain.Name == "" && c.Domain.DNSDomain != "" {
		c.Domain.Name = strings.ToUpper(strings.Split(c.Domain.DNSDomain, ".")[0])
	}
	c.Domain.NameAuto = nameAuto
	if c.LDAP.BaseDN == "" && c.Domain.DNSDomain != "" {
		c.LDAP.BaseDN = domainToBaseDN(c.Domain.DNSDomain)
	}
	return nil
}

func (c *Config) applyKerberosDefaults(resolveIdentity bool) error {
	hasBindCreds := strings.TrimSpace(c.LDAP.BindDN) != "" && strings.TrimSpace(c.LDAP.BindPassword) != ""
	if c.Kerberos == nil && hasBindCreds && !c.IsProxyProfile() {
		return nil
	}
	if c.Kerberos == nil {
		c.Kerberos = &KerberosConfig{}
	}
	if c.IsProxyProfile() && c.Kerberos.CredentialBackend == "" {
		c.Kerberos.CredentialBackend = "keytab"
	}
	if strings.TrimSpace(c.Kerberos.Keytab) == "" && c.Profile() != WindowsProxyProfile {
		c.Kerberos.Keytab = defaultKerberosKeytabPath
	}
	if resolveIdentity {
		if err := c.resolveJoinIdentity(); err != nil {
			return err
		}
	}
	if strings.TrimSpace(c.Kerberos.Principal) == "" && c.Profile() != WindowsProxyProfile {
		c.Kerberos.Principal = defaultMachinePrincipal(c.Domain.DNSDomain, c.Domain.Name)
		c.principalSelection = keytabutil.Selection{Principal: c.Kerberos.Principal, Source: "hostname"}
	}
	return nil
}

func (c *Config) applyRescanDefaults() {
	if c.Domain.TrustDomainRescanMins == 0 {
		c.Domain.TrustDomainRescanMins = 60
	}
	if c.Domain.DCRescanMins == 0 {
		c.Domain.DCRescanMins = 60
	}
	if c.Domain.SiteRescanMins == 0 {
		c.Domain.SiteRescanMins = 24 * 60
	}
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
		return errors.New("configuration is required")
	}
	if err := c.validateProfile(); err != nil {
		return err
	}
	if err := c.validateRuntimeTrust(checkFiles); err != nil {
		return err
	}
	if err := c.validateRuntimeSettings(checkFiles); err != nil {
		return err
	}
	if err := c.validateCommonPolicy(); err != nil {
		return err
	}
	if err := c.validateAuthentication(checkFiles); err != nil {
		return err
	}
	if (c.WinbindEnabled() || c.IsProxyProfile()) && (c.ProtocolVersion < 31 || c.ProtocolVersion > 33) {
		return fmt.Errorf("protocol_version must be between 31 and 33 (got %d)", c.ProtocolVersion)
	}
	return nil
}

func (c *Config) validateRuntimeTrust(checkFiles bool) error {
	if checkFiles {
		if err := c.RequireCredentialBackend(); err != nil {
			return err
		}
	}
	if err := c.validateTLSRevocation(); err != nil {
		return err
	}
	if !checkFiles {
		return nil
	}
	policy := ldaptransport.Policy{Protection: c.LDAP.Protection, CAFile: c.LDAP.TLSCAFile, Revocation: c.LDAP.TLSRevocation}
	if c.ldapTrust != nil {
		if !c.ldapTrust.Matches(policy) {
			return errors.New("LDAP trust snapshot does not match configuration policy")
		}
		return nil
	}
	trust, err := ldaptransport.NewTrustWithDiagnostics(policy, c.warnf)
	if err != nil {
		return fmt.Errorf("load ldap trust: %w", err)
	}
	c.ldapTrust = trust
	return nil
}

func (c *Config) validateRuntimeSettings(checkFiles bool) error {
	if !c.IsProxyProfile() && !c.HasLinuxRuntimeOptions() {
		return nil
	}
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
	return nil
}

func (c *Config) validateKDCOverrides() error {
	if c.Kerberos == nil {
		return nil
	}
	for _, raw := range []string{c.Kerberos.KDCOverride, c.Kerberos.KrbtgtKDCOverride} {
		if raw == "" {
			continue
		}
		address := raw
		if !strings.Contains(address, "://") {
			address = "udp://" + address
		}
		endpoint, err := url.Parse(address)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(endpoint.Hostname(), "."))
		ip := net.ParseIP(host)
		if (host == "localhost" || (ip != nil && ip.IsLoopback())) && (endpoint.Port() == "" || endpoint.Port() == strconv.Itoa(serviceport.Kerberos)) {
			return errors.New("the Kerberos override cannot target the daemon localhost:88 proxy: bootstrap cycle")
		}
	}
	return nil
}

func (c *Config) validateCommonPolicy() error {
	if c.LDAP.PageSize < 0 || c.LDAP.PageSize > 10000 {
		return errors.New("ldap.page_size must be between 1 and 10000; zero selects the default")
	}
	if err := c.validateKDCOverrides(); err != nil {
		return err
	}
	if err := c.HostIntegration.Validate(); err != nil {
		return fmt.Errorf("host_integration: %w", err)
	}
	if err := c.CacheLimits.validate(); err != nil {
		return err
	}
	limits := c.ServiceLimits
	if limits.MaxConnections < 0 || limits.MaxWorkers < 0 || limits.MaxBytes < 0 || limits.IOTimeout < 0 || limits.RequestTimeout < 0 || limits.ShutdownTimeout < 0 {
		return errors.New("service_limits values must be non-negative; zero selects defaults")
	}
	if c.Domain.DNSDomain == "" {
		return errors.New("domain dns_domain is required")
	}

	return nil
}

func (c *Config) validateAuthentication(checkFiles bool) error {
	hasBindCreds := c.LDAP.BindDN != "" && c.LDAP.BindPassword != ""
	hasKerberos := c.Kerberos != nil && ((c.Kerberos.Keytab != "" && (c.Kerberos.Principal != "" || c.IsProxyProfile())) || (!checkFiles && c.IsProxyProfile()))

	if !hasBindCreds && !hasKerberos {
		return errors.New("either LDAP bind credentials or Kerberos configuration is required")
	}

	if checkFiles && hasKerberos {
		if _, err := os.Stat(c.Kerberos.Keytab); err != nil {
			return fmt.Errorf("keytab file not found: %w", err)
		}
	}

	return nil
}

// Snapshot clones Kerberos and optional runtime policy blocks while retaining
// the cached LDAP trust pointer. A nil receiver returns nil.
func (c *Config) Snapshot() *Config {
	if c == nil {
		return nil
	}
	return c.snapshotRequired()
}

// snapshotRequired clones policy for callers that already require a nonnil configuration.
func (c *Config) snapshotRequired() *Config {
	snapshot := *c
	if c.Kerberos != nil {
		kerberos := *c.Kerberos
		if kerberos.JoinIdentity != nil {
			identity := *kerberos.JoinIdentity
			kerberos.JoinIdentity = &identity
		}
		snapshot.Kerberos = &kerberos
	}
	snapshot.Winbind = cloneValue(c.Winbind)
	snapshot.cloneIdentityQueries()
	if snapshot.Winbind != nil {
		snapshot.Winbind.Enabled = cloneValue(c.Winbind.Enabled)
	}
	snapshot.cloneWindows()
	snapshot.cloneAutomount()
	return &snapshot
}

// ValidateReload rejects restart-only changes before validating next. It does
// not install the candidate, though validation may populate its defaults.
func (c *Config) ValidateReload(next *Config) error {
	if c == nil || next == nil {
		return errors.New("reload requires two configuration snapshots")
	}
	if !reflect.DeepEqual(c.AutomountSync, next.AutomountSync) {
		return errors.New("restart required for automount_sync policy changes")
	}
	if c.CredentialBackend() != next.CredentialBackend() {
		return errors.New("restart required for machine credential backend changes")
	}
	if (c.IsProxyProfile() || c.HasLinuxRuntimeOptions()) && c.MachineIdentity() != next.MachineIdentity() {
		return errors.New("restart required for machine credential identity changes")
	}
	if c.Profile() == LinuxWinbindProfile && joinReloadIdentity(c) != joinReloadIdentity(next) {
		return errors.New("restart required for joined machine ownership changes")
	}
	previousStatic, nextStatic := *c.snapshotRequired(), *next.snapshotRequired()
	previousStatic.Kerberos, nextStatic.Kerberos = nil, nil
	previousStatic.ldapTrust, nextStatic.ldapTrust = nil, nil
	previousStatic.warnf, nextStatic.warnf = nil, nil
	previousStatic.principalSelection, nextStatic.principalSelection = keytabutil.Selection{}, keytabutil.Selection{}
	previousStatic.LDAPProxy, nextStatic.LDAPProxy = nil, nil
	previousStatic.LDAP, nextStatic.LDAP = LDAPConfig{BaseDN: c.LDAP.BaseDN}, LDAPConfig{BaseDN: next.LDAP.BaseDN}
	previousStatic.ldapPageSizeDefaulted, nextStatic.ldapPageSizeDefaulted = false, false
	if !reflect.DeepEqual(previousStatic, nextStatic) {
		return errors.New("restart required for runtime, listeners, logging, socket, protocol, domain, base DN, discovery, DNS, limits or host-integration changes")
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
func detectDNSDomain(appLogger *logging.Logger) string {
	// Method 1: Try to get domain from hostname
	if domain := getDomainFromHostname(); domain != "" {
		return domain
	}

	// Method 2: Try reverse DNS lookup of primary IPv4
	if domain := getDomainFromReverseDNS(appLogger); domain != "" {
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
func getDomainFromReverseDNS(appLogger *logging.Logger) string {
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
	names, err := dns.LookupAddrCached(appLogger, primaryIP.String())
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

	short, _, _ := strings.Cut(hostname, ".")
	short = strings.ToUpper(strings.TrimSpace(short))
	if short == "" {
		return ""
	}

	return short + "$@" + realm
}
