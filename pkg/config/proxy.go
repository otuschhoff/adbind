package config

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldappolicy"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

// Runtime profiles select configuration policy; host support is checked separately.
const (
	LinuxWinbindProfile = "linux_winbind"
	WindowsProxyProfile = "windows_proxy"

	listenerNameLDAP      = "ldap"
	protectionModeTLS     = "tls"
	protectionModeGSSSeal = "gss_seal"
	transportTCP          = "tcp"
	transportUDP          = "udp"

	defaultProxyNegativeTTL      = 5 * time.Second
	defaultProxyAuthDeadline     = 10 * time.Second
	defaultProxyAuthMaxDCs       = 3
	defaultProxyAuthMaxConcur    = 64
	defaultProxyCallerRatePerSec = 10
	defaultProxyAcctRatePerSec   = 1
	defaultPasswordCacheFreshTTL = 60 * time.Second
	defaultPasswordCacheVerifTTL = 8 * time.Hour
	defaultPasswordCacheMaxEnts  = 1000
	defaultPasswordCacheMaxBytes = int64(4 << 20)
	maxTCPUDPPort                = 65535
	maxDNSNameLen                = 253
	maxDNSLabelLen               = 63
	maxProxySearchBases          = 64
	maxProxyAllowedAttrs         = 128
)

// ErrRuntimeUnsupported identifies Windows proxy policy without its native runtime.
var ErrRuntimeUnsupported = errors.New("windows_proxy requires the Windows proxy runtime")

// ErrLinuxProxyRuntimeUnavailable prevents optional Linux policy from using the legacy owner.
var ErrLinuxProxyRuntimeUnavailable = errors.New("optional Linux listener policy requires the shared Linux runtime, not the legacy fixed-port owner")

// RuntimeConfig leaves an omitted profile at the Linux compatibility default.
type RuntimeConfig struct {
	Profile string `yaml:"profile"`
}

// ListenersConfig uses nil entries to retain each profile's listener defaults.
type ListenersConfig struct {
	DNS      *ListenerConfig `yaml:"dns"`
	Kerberos *ListenerConfig `yaml:"kerberos"`
	LDAP     *ListenerConfig `yaml:"ldap"`
}

// ListenerConfig preserves omitted overrides separately from explicit false or zero values.
type ListenerConfig struct {
	Enabled        *bool    `yaml:"enabled"`
	Address        string   `yaml:"address"`
	Port           *int     `yaml:"port"`
	Transports     []string `yaml:"transports"`
	AllowedClients []string `yaml:"allowed_clients"`
	TrustedLocal   *bool    `yaml:"trusted_local"`
	TLSCertificate string   `yaml:"tls_certificate"`
	TLSPrivateKey  string   `yaml:"tls_private_key"`
}

// LDAPProxyConfig restricts exposed searches and machine protection independently
// of the caller authentication policy.
type LDAPProxyConfig struct {
	MachineProtection string         `yaml:"machine_protection"`
	CacheEnabled      *bool          `yaml:"cache_enabled"`
	NegativeTTL       *time.Duration `yaml:"negative_ttl"`
	SearchBases       []string       `yaml:"search_bases"`
	AllowedAttributes []string       `yaml:"allowed_attributes"`
	Auth              LDAPAuthConfig `yaml:"auth"`
}

// LDAPAuthConfig bounds caller authentication; racing requires a separate risk acknowledgment.
type LDAPAuthConfig struct {
	Mode                 string              `yaml:"mode"`
	Deadline             *time.Duration      `yaml:"deadline"`
	MaxDCs               *int                `yaml:"max_dcs"`
	MaxConcurrent        *int                `yaml:"max_concurrent"`
	CallerRatePerSecond  *int                `yaml:"caller_rate_per_second"`
	AccountRatePerSecond *int                `yaml:"account_rate_per_second"`
	PasswordCache        PasswordCacheConfig `yaml:"password_cache"`
}

// PasswordCacheConfig makes verifier caching opt-in with age and capacity bounds.
type PasswordCacheConfig struct {
	Enabled     *bool          `yaml:"enabled"`
	FreshTTL    *time.Duration `yaml:"fresh_ttl"`
	AbsoluteTTL *time.Duration `yaml:"absolute_ttl"`
	VerifierTTL *time.Duration `yaml:"verifier_ttl"`
	MaxEntries  *int           `yaml:"max_entries"`
	MaxBytes    *int64         `yaml:"max_bytes"`
}

// LoggingConfig leaves nil sink and queue overrides to profile-specific defaults.
type LoggingConfig struct {
	EventLog       EventLogConfig `yaml:"eventlog"`
	Syslog         SyslogConfig   `yaml:"syslog"`
	File           FileLogConfig  `yaml:"file"`
	MaxQueueEvents *int           `yaml:"max_queue_events"`
	MaxQueueBytes  *int64         `yaml:"max_queue_bytes"`
}

// EventLogConfig distinguishes default Windows event logging from explicit disablement.
type EventLogConfig struct {
	Enabled *bool `yaml:"enabled"`
}

// SyslogConfig permits TCP or TLS delivery; TLS client credentials must be paired.
type SyslogConfig struct {
	Enabled        *bool  `yaml:"enabled"`
	Transport      string `yaml:"transport"`
	Address        string `yaml:"address"`
	TLSCAFile      string `yaml:"tls_ca_file"`
	TLSCertificate string `yaml:"tls_certificate"`
	TLSPrivateKey  string `yaml:"tls_private_key"`
}

// FileLogConfig bounds file rotation and retention independently of sink enablement.
type FileLogConfig struct {
	Enabled          *bool  `yaml:"enabled"`
	Path             string `yaml:"path"`
	MaxSizeMiB       *int   `yaml:"max_size_mib"`
	MaxRetainedFiles *int   `yaml:"max_retained_files"`
	Compress         *bool  `yaml:"compress"`
}

// EffectiveListener contains resolved defaults and normalized, copied transport
// and client-network lists rather than pointers into the source configuration.
type EffectiveListener struct {
	Enabled        bool     `json:"enabled"`
	Address        string   `json:"address"`
	Port           int      `json:"port"`
	Transports     []string `json:"transports"`
	AllowedClients []string `json:"allowed_clients"`
	TrustedLocal   bool     `json:"trusted_local"`
	TLSCertificate string   `json:"tls_certificate,omitempty"`
	TLSPrivateKey  string   `json:"tls_private_key,omitempty"`
}

// EffectivePasswordCache contains concrete verifier-cache limits even when caching is disabled.
type EffectivePasswordCache struct {
	Enabled     bool          `json:"enabled"`
	FreshTTL    time.Duration `json:"fresh_ttl"`
	AbsoluteTTL time.Duration `json:"absolute_ttl"`
	VerifierTTL time.Duration `json:"verifier_ttl"`
	MaxEntries  int           `json:"max_entries"`
	MaxBytes    int64         `json:"max_bytes"`
}

// EffectiveAuth separates concrete caller-authentication limits from machine-query protection.
type EffectiveAuth struct {
	Mode                 string                 `json:"mode"`
	Deadline             time.Duration          `json:"deadline"`
	MaxDCs               int                    `json:"max_dcs"`
	MaxConcurrent        int                    `json:"max_concurrent"`
	CallerRatePerSecond  int                    `json:"caller_rate_per_second"`
	AccountRatePerSecond int                    `json:"account_rate_per_second"`
	PasswordCache        EffectivePasswordCache `json:"password_cache"`
}

// EffectiveLDAPProxy carries resolved search exposure, cache and authentication
// policy without retaining the source search-base or attribute slices.
type EffectiveLDAPProxy struct {
	CacheEnabled      bool          `json:"cache_enabled"`
	NegativeTTL       time.Duration `json:"negative_ttl"`
	SearchBases       []string      `json:"search_bases"`
	AllowedAttributes []string      `json:"allowed_attributes"`
	Auth              EffectiveAuth `json:"auth"`
	Protection        string        `json:"protection"`
}

// EffectiveLogging resolves sink defaults and queue bounds without opening sinks
// or reading the configured certificate, key or log paths.
type EffectiveLogging struct {
	NativeLocalEnabled bool   `json:"native_local_enabled,omitempty"`
	EventLogEnabled    bool   `json:"eventlog_enabled"`
	SyslogEnabled      bool   `json:"syslog_enabled"`
	SyslogTransport    string `json:"syslog_transport"`
	SyslogAddress      string `json:"syslog_address"`
	SyslogCAFile       string `json:"syslog_ca_file,omitempty"`
	SyslogCertFile     string `json:"syslog_cert_file,omitempty"`
	SyslogKeyFile      string `json:"syslog_key_file,omitempty"`
	FileEnabled        bool   `json:"file_enabled"`
	FilePath           string `json:"file_path"`
	MaxSizeMiB         int    `json:"max_size_mib"`
	MaxRetainedFiles   int    `json:"max_retained_files"`
	Compress           bool   `json:"compress"`
	MaxQueueEvents     int    `json:"max_queue_events"`
	MaxQueueBytes      int64  `json:"max_queue_bytes"`
}

// ProxySettings contains configuration metadata only, never credential bytes.
type ProxySettings struct {
	CredentialBackend credentialbackend.Kind `json:"credential_backend"`
	Profile           string                 `json:"profile"`
	Domain            string                 `json:"domain"`
	DNS               EffectiveListener      `json:"dns"`
	Kerberos          EffectiveListener      `json:"kerberos"`
	LDAP              EffectiveListener      `json:"ldap"`
	LDAPProxy         EffectiveLDAPProxy     `json:"ldap_proxy"`
	Logging           EffectiveLogging       `json:"logging"`
	Identity          keytabutil.Selection   `json:"identity"`
	KeytabPath        string                 `json:"keytab_path"`
	JoinIdentityFile  string                 `json:"join_identity_file,omitempty"`
}

// WindowsSettings retains the Windows-facing name for shared proxy policy metadata.
type WindowsSettings = ProxySettings

// IsProxyProfile reports Windows proxy policy and treats a nil configuration as false.
func (c *Config) IsProxyProfile() bool {
	return c != nil && c.Profile() == WindowsProxyProfile
}

// Profile applies the Linux default without validating host support; c must be nonnil.
func (c *Config) Profile() string {
	if c.Runtime.Profile == "" {
		return LinuxWinbindProfile
	}
	return c.Runtime.Profile
}

func (c *Config) validateProfile() error {
	if c == nil {
		return errors.New("configuration is required")
	}
	if _, err := c.EffectiveAutomountSync(); err != nil {
		return err
	}
	profile := c.Profile()
	if err := c.validateJoinIdentityPath(profile); err != nil {
		return err
	}
	if err := c.validateProfileCredentialPolicy(profile); err != nil {
		return err
	}
	switch profile {
	case LinuxWinbindProfile:
		return c.validateLinuxProfile()
	case WindowsProxyProfile:
		if c.IdentityQueries != nil {
			return errors.New("identity_queries is unsupported in windows_proxy")
		}
		if c.Winbind != nil {
			return errors.New("winbind configuration is unsupported in windows_proxy")
		}
	default:
		return errors.New("runtime.profile must be linux_winbind or windows_proxy; Linux enables LDAP with listeners.ldap.enabled")
	}
	return nil
}

func (c *Config) validateJoinIdentityPath(profile string) error {
	if c.Kerberos == nil || c.Kerberos.JoinIdentityFile == "" {
		return nil
	}
	if profile != LinuxWinbindProfile {
		return errors.New("kerberos.join_identity_file is supported only on Linux")
	}
	path := c.Kerberos.JoinIdentityFile
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\r\n") {
		return errors.New("kerberos.join_identity_file must be an absolute valid path")
	}
	return nil
}

func (c *Config) validateProfileCredentialPolicy(profile string) error {
	kerberos := c.Kerberos
	if kerberos == nil {
		return nil
	}
	backend, err := credentialbackend.Parse(kerberos.CredentialBackend)
	if err != nil {
		return fmt.Errorf("validate profile credential policy: %w", err)
	}
	if backend != credentialbackend.SSPI {
		return nil
	}
	if profile != WindowsProxyProfile {
		return errors.New("SSPI credentials require runtime.profile: windows_proxy")
	}
	if kerberos.Keytab != "" || kerberos.Principal != "" {
		return errors.New("SSPI credentials do not accept kerberos.keytab or kerberos.principal")
	}
	if c.LDAP.BindDN != "" || c.LDAP.BindPassword != "" {
		return errors.New("SSPI credentials cannot fall back to LDAP simple-bind credentials")
	}
	return nil
}

func (c *Config) validateLinuxProfile() error {
	if c.Logging != nil && c.Logging.EventLog.Enabled != nil {
		return errors.New("logging.eventlog is unsupported on Linux; use native journal/stdout, file or syslog logging")
	}
	if !c.LDAP.UseTLS {
		return errors.New("ldap.use_tls: false is no longer supported; verified LDAP TLS is required")
	}
	if c.LDAP.Protection != "" && c.LDAP.Protection != "tls" {
		return errors.New("linux_winbind currently supports only ldap.protection: tls")
	}
	if c.WinbindEnabled() {
		return nil
	}
	usesLegacySettings := c.SocketPath != "" || c.ProtocolVersion != 0 || c.Domain.LocalSID != ""
	if usesLegacySettings {
		return errors.New("legacy winbind socket/protocol/local SID settings require winbind.enabled: true")
	}
	if !c.ReadOnlyQueriesEnabled() && (c.LDAP.HomeDirBase != "" || c.Domain.NetbiosName != "") {
		return errors.New("NSS home/domain settings require an enabled legacy or read-only identity query endpoint")
	}
	return nil
}

// RequireSupportedRuntime validates profile, credential-backend and host support
// without opening listeners or authenticating to the domain.
func (c *Config) RequireSupportedRuntime() error {
	if err := c.validateProfile(); err != nil {
		return err
	}
	if err := c.RequireCredentialBackend(); err != nil {
		return err
	}
	if err := validateHostProfile(c.Profile()); err != nil {
		return err
	}
	if c.Profile() == WindowsProxyProfile && !nativeWindowsProxy() {
		return ErrRuntimeUnsupported
	}
	return nil
}

// RequireLegacyRuntime prevents optional listener policy from reaching the
// fixed-port legacy infrastructure owner.
func (c *Config) RequireLegacyRuntime() error {
	if err := c.RequireSupportedRuntime(); err != nil {
		return err
	}
	if c.AutomountSyncEnabled() {
		return errors.New("automount sync requires the shared Linux runtime")
	}
	if c.HasLinuxRuntimeOptions() {
		return ErrLinuxProxyRuntimeUnavailable
	}
	return nil
}

// CheckRiskAcknowledgments requires explicit consent for enabled authentication
// racing and password caching; it does not change either setting.
func (s ProxySettings) CheckRiskAcknowledgments(authRace, passwordCache bool) error {
	if s.LDAPProxy.Auth.Mode == "race" && !authRace {
		return errors.New("auth racing requires --acknowledge-auth-race-risk")
	}
	if s.LDAPProxy.Auth.PasswordCache.Enabled && !passwordCache {
		return errors.New("password caching requires --acknowledge-password-cache-risk")
	}
	return nil
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// EffectiveWindowsSettings requires Windows proxy policy, not a Windows host;
// runtime availability is checked separately by RequireSupportedRuntime.
func (c *Config) EffectiveWindowsSettings() (WindowsSettings, error) {
	if c == nil || c.Profile() != WindowsProxyProfile {
		return WindowsSettings{}, errors.New("runtime.profile must be windows_proxy for Windows settings")
	}
	return c.EffectiveProxySettings()
}

// EffectiveProxySettings validates and resolves proxy policy for either profile
// without opening listeners, reading credential files or contacting the domain.
func (c *Config) EffectiveProxySettings() (ProxySettings, error) {
	if err := c.validateProfile(); err != nil {
		return WindowsSettings{}, err
	}
	profile := c.Profile()
	if profile != WindowsProxyProfile && profile != LinuxWinbindProfile {
		return WindowsSettings{}, errors.New("proxy settings require a supported runtime profile")
	}
	domain, err := dnsDomain(c.Domain.DNSDomain)
	if err != nil {
		return WindowsSettings{}, err
	}
	settings := ProxySettings{Profile: profile, Domain: domain, CredentialBackend: c.CredentialBackend()}
	if listenerErr := c.resolveProxyListeners(&settings); listenerErr != nil {
		return WindowsSettings{}, listenerErr
	}
	settings.LDAPProxy, err = c.resolveLDAPProxy(domain)
	if err != nil {
		return WindowsSettings{}, err
	}
	settings.Logging, err = effectiveProxyLogging(c.Logging, domain, profile)
	if err != nil {
		return WindowsSettings{}, err
	}
	if profile == WindowsProxyProfile && (c.SocketPath != "" || c.HostIntegration.Enabled()) {
		return WindowsSettings{}, fmt.Errorf("%s does not support socket_path or Linux host integration", profile)
	}
	if identityErr := c.resolveProxyIdentity(&settings); identityErr != nil {
		return WindowsSettings{}, identityErr
	}
	if pathErr := c.validateProxyPaths(&settings); pathErr != nil {
		return WindowsSettings{}, pathErr
	}
	return settings, nil
}

func (c *Config) resolveProxyListeners(settings *ProxySettings) error {
	listeners := ListenersConfig{}
	if c.Listeners != nil {
		listeners = *c.Listeners
	}
	for _, item := range []struct {
		name string
		port int
		raw  *ListenerConfig
		out  *EffectiveListener
	}{
		{"dns", serviceport.DNS, listeners.DNS, &settings.DNS},
		{"kerberos", serviceport.Kerberos, listeners.Kerberos, &settings.Kerberos},
		{listenerNameLDAP, serviceport.LDAP, listeners.LDAP, &settings.LDAP},
	} {
		enabled := settings.Profile == WindowsProxyProfile || item.name != listenerNameLDAP
		listener, err := effectiveListenerWithDefault(item.name, item.port, item.raw, enabled)
		if err != nil {
			return err
		}
		*item.out = listener
	}
	return listenerConflicts(settings.DNS, settings.Kerberos, settings.LDAP)
}

func (c *Config) resolveLDAPProxy(domain string) (EffectiveLDAPProxy, error) {
	proxy := LDAPProxyConfig{}
	if c.LDAPProxy != nil {
		proxy = *c.LDAPProxy
	}
	protection, err := c.proxyMachineProtection(proxy.MachineProtection)
	if err != nil {
		return EffectiveLDAPProxy{}, err
	}
	auth, cache := proxy.Auth, proxy.Auth.PasswordCache
	settings := EffectiveLDAPProxy{
		CacheEnabled: *cmp.Or(proxy.CacheEnabled, new(true)),
		NegativeTTL:  *cmp.Or(proxy.NegativeTTL, new(defaultProxyNegativeTTL)),
		SearchBases:  slices.Clone(proxy.SearchBases), AllowedAttributes: slices.Clone(proxy.AllowedAttributes),
		Protection: protection,
		Auth: EffectiveAuth{
			Mode:                 defaultString(auth.Mode, "single_dc"),
			Deadline:             *cmp.Or(auth.Deadline, new(defaultProxyAuthDeadline)),
			MaxDCs:               *cmp.Or(auth.MaxDCs, new(defaultProxyAuthMaxDCs)),
			MaxConcurrent:        *cmp.Or(auth.MaxConcurrent, new(defaultProxyAuthMaxConcur)),
			CallerRatePerSecond:  *cmp.Or(auth.CallerRatePerSecond, new(defaultProxyCallerRatePerSec)),
			AccountRatePerSecond: *cmp.Or(auth.AccountRatePerSecond, new(defaultProxyAcctRatePerSec)),
			PasswordCache: EffectivePasswordCache{
				Enabled:     *cmp.Or(cache.Enabled, new(false)),
				FreshTTL:    *cmp.Or(cache.FreshTTL, new(defaultPasswordCacheFreshTTL)),
				AbsoluteTTL: *cmp.Or(cache.AbsoluteTTL, new(time.Hour)),
				VerifierTTL: *cmp.Or(cache.VerifierTTL, new(defaultPasswordCacheVerifTTL)),
				MaxEntries:  *cmp.Or(cache.MaxEntries, new(defaultPasswordCacheMaxEnts)),
				MaxBytes:    *cmp.Or(cache.MaxBytes, new(defaultPasswordCacheMaxBytes)),
			},
		},
	}
	if settings.SearchBases == nil {
		settings.SearchBases = []string{defaultString(c.LDAP.BaseDN, domainToBaseDN(domain))}
	}
	if settings.AllowedAttributes == nil {
		settings.AllowedAttributes = []string{"objectClass", schema.AttrObjectGUID, schema.AttrObjectSID, "distinguishedName", "cn", "name", schema.AttrSAMAccountName, "userPrincipalName", "member", "memberOf", "primaryGroupID"}
	}
	return settings, validateLDAPProxy(c, settings, domain)
}

func (c *Config) proxyMachineProtection(override string) (string, error) {
	if override == "" {
		return defaultString(c.LDAP.Protection, protectionModeTLS), nil
	}
	if c.Profile() != LinuxWinbindProfile {
		return "", errors.New("ldap_proxy.machine_protection is Linux proxy-only; Windows uses ldap.protection")
	}
	switch override {
	case protectionModeTLS:
		return override, nil
	case protectionModeGSSSeal:
		if !c.LinuxLDAPProxyEnabled() {
			return "", errors.New("ldap_proxy.machine_protection: gss_seal requires an enabled LDAP proxy")
		}
	default:
		return "", errors.New("ldap_proxy.machine_protection must be tls or gss_seal; TLS plus SASL sealing is unsupported")
	}
	if c.LDAP.Server != "" {
		endpoint, err := ldaptransport.Endpoint(c.LDAP.Server)
		if err != nil || endpoint.Scheme != listenerNameLDAP {
			return "", errors.New("proxy machine sealing requires ldap.server: ldap://; winbind and user Bind still require verified StartTLS")
		}
	}
	return override, nil
}

func (c *Config) resolveProxyIdentity(settings *ProxySettings) error {
	if c.Kerberos == nil {
		return nil
	}
	principal := c.Kerberos.Principal
	if principal != "" {
		if _, principalErr := keytabutil.ParsePrincipal(principal, strings.ToUpper(settings.Domain)); principalErr != nil {
			return fmt.Errorf("kerberos.principal: %w", principalErr)
		}
	}
	settings.KeytabPath = c.Kerberos.Keytab
	settings.JoinIdentityFile = c.Kerberos.JoinIdentityFile
	settings.Identity = c.principalSelection
	settings.Identity.Principal = principal
	if settings.Identity.Source == "" && principal != "" {
		settings.Identity.Source = "explicit"
	}
	return nil
}

func (c *Config) validateProxyPaths(settings *ProxySettings) error {
	for _, file := range []struct{ name, path string }{
		{"kerberos.keytab", settings.KeytabPath},
		{"ldap.tls_ca_file", c.LDAP.TLSCAFile},
		{"listeners.ldap.tls_certificate", settings.LDAP.TLSCertificate},
		{"listeners.ldap.tls_private_key", settings.LDAP.TLSPrivateKey},
		{"logging.syslog.tls_ca_file", settings.Logging.SyslogCAFile},
		{"logging.syslog.tls_certificate", settings.Logging.SyslogCertFile},
		{"logging.syslog.tls_private_key", settings.Logging.SyslogKeyFile},
		{"logging.file.path", settings.Logging.FilePath},
	} {
		if strings.ContainsAny(file.path, "\x00\r\n") || (file.path != "" && strings.TrimSpace(file.path) == "") {
			return fmt.Errorf("%s must be a valid file path", file.name)
		}
		if c.HasLinuxRuntimeOptions() && file.path != "" && !filepath.IsAbs(file.path) {
			return fmt.Errorf("%s must be an absolute path for Linux proxy policy", file.name)
		}
	}
	if settings.Profile == LinuxWinbindProfile && settings.Logging.FileEnabled && settings.Logging.FilePath == "" {
		return errors.New("logging.file.path is required when file logging is enabled on Linux")
	}
	return nil
}

func parseListenerAddress(name, address string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, fmt.Errorf("listeners.%s.address must be an explicit unicast or wildcard IP without a zone", name)
	}
	return ip, nil
}

func effectiveListenerWithDefault(name string, port int, raw *ListenerConfig, enabled bool) (EffectiveListener, error) {
	cfg := ListenerConfig{}
	if raw != nil {
		cfg = *raw
	}
	transports := slices.Clone(cfg.Transports)
	if transports == nil {
		transports = []string{transportUDP, transportTCP}
		if name == listenerNameLDAP {
			transports = []string{transportTCP}
		}
	}
	result := EffectiveListener{
		Enabled:    *cmp.Or(cfg.Enabled, &enabled),
		Address:    defaultString(cfg.Address, "127.0.0.1"),
		Port:       *cmp.Or(cfg.Port, &port),
		Transports: transports, AllowedClients: slices.Clone(cfg.AllowedClients),
		TLSCertificate: cfg.TLSCertificate, TLSPrivateKey: cfg.TLSPrivateKey,
	}
	ip, err := parseListenerAddress(name, result.Address)
	if err != nil {
		return result, err
	}
	result.Address = ip.String()
	if result.Port < 1 || result.Port > maxTCPUDPPort || len(transports) == 0 {
		return result, fmt.Errorf("listeners.%s requires port 1-65535 and at least one transport", name)
	}
	if transportErr := validateListenerTransports(name, transports); transportErr != nil {
		return result, transportErr
	}
	slices.Sort(result.Transports)
	if clientErr := normalizeListenerClients(name, result.AllowedClients); clientErr != nil {
		return result, clientErr
	}
	if result.Enabled && !ip.IsLoopback() && len(result.AllowedClients) == 0 {
		return result, fmt.Errorf("non-loopback listeners.%s requires allowed_clients", name)
	}
	if name == listenerNameLDAP {
		result.TrustedLocal = *cmp.Or(cfg.TrustedLocal, new(ip.IsLoopback()))
		return result, validateLDAPListenerTrust(&result, ip.IsLoopback())
	}
	if cfg.TrustedLocal != nil || cfg.TLSCertificate != "" || cfg.TLSPrivateKey != "" {
		return result, fmt.Errorf("listeners.%s does not support LDAP trust/TLS options", name)
	}
	return result, nil
}

func validateListenerTransports(name string, transports []string) error {
	seen := make(map[string]bool)
	for _, transport := range transports {
		if (transport != transportTCP && transport != transportUDP) || (name == listenerNameLDAP && transport != transportTCP) || seen[transport] {
			return fmt.Errorf("listeners.%s has unsupported or duplicate transports", name)
		}
		seen[transport] = true
	}
	return nil
}

func normalizeListenerClients(name string, clients []string) error {
	for index, client := range clients {
		prefix, err := netip.ParsePrefix(client)
		if err != nil || prefix.Addr().Is4In6() {
			return fmt.Errorf("listeners.%s.allowed_clients requires CIDR networks", name)
		}
		clients[index] = prefix.Masked().String()
	}
	slices.Sort(clients)
	return nil
}

func validateLDAPListenerTrust(listener *EffectiveListener, isLoopback bool) error {
	if listener.TrustedLocal && !isLoopback {
		return errors.New("listeners.ldap.trusted_local requires a loopback bind address")
	}
	if (listener.TLSCertificate == "") != (listener.TLSPrivateKey == "") {
		return errors.New("listeners.ldap requires both TLS certificate and private key or neither")
	}
	return nil
}

func listenerConflicts(listeners ...EffectiveListener) error {
	for left, a := range listeners {
		if !a.Enabled {
			continue
		}
		for _, b := range listeners[left+1:] {
			if !b.Enabled || a.Port != b.Port {
				continue
			}
			if listenerEndpointsOverlap(&a, &b) {
				return errors.New("listeners contain conflicting address/port/transport endpoints")
			}
		}
	}
	return nil
}

func listenerEndpointsOverlap(a, b *EffectiveListener) bool {
	ipA, _ := netip.ParseAddr(a.Address)
	ipB, _ := netip.ParseAddr(b.Address)
	overlap := ipA == ipB || (ipA.Is4() == ipB.Is4() && (ipA.IsUnspecified() || ipB.IsUnspecified()))
	return overlap && slices.ContainsFunc(a.Transports, func(transport string) bool {
		return slices.Contains(b.Transports, transport)
	})
}

func dnsDomain(raw string) (string, error) {
	domain := strings.ToLower(strings.TrimSuffix(raw, "."))
	if domain == "" || len(domain) > maxDNSNameLen || net.ParseIP(domain) != nil {
		return "", errors.New("domain.dns_domain must be an AD DNS domain")
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > maxDNSLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("domain.dns_domain has an invalid DNS label")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", errors.New("domain.dns_domain has an invalid DNS label")
			}
		}
	}
	return domain, nil
}

func validateLDAPProxy(c *Config, p EffectiveLDAPProxy, domain string) error {
	if err := ldaptransport.ValidatePolicy(ldaptransport.Policy{Protection: p.Protection}); err != nil {
		return fmt.Errorf("validate ldap proxy protection: %w", err)
	}
	if c.Profile() == WindowsProxyProfile && c.LDAP.UseTLS != (p.Protection != protectionModeGSSSeal) {
		return errors.New("ldap.use_tls must match ldap.protection; TLS cannot be silently disabled")
	}
	if (c.Profile() == WindowsProxyProfile || c.LinuxLDAPProxyEnabled() || c.AutomountSyncEnabled()) && (c.LDAP.BindDN != "" || c.LDAP.BindPassword != "") {
		return fmt.Errorf("%s machine queries require a keytab, not LDAP bind credentials", c.Profile())
	}
	if err := validateLDAPProxySearch(c.LDAP.BaseDN, domain, &p); err != nil {
		return err
	}
	return validateLDAPProxyAuth(&p.Auth)
}

func validateLDAPProxySearch(baseDN, domain string, p *EffectiveLDAPProxy) error {
	if p.NegativeTTL < 0 || p.NegativeTTL > defaultProxyNegativeTTL || len(p.SearchBases) == 0 || len(p.SearchBases) > maxProxySearchBases || len(p.AllowedAttributes) == 0 || len(p.AllowedAttributes) > maxProxyAllowedAttrs {
		return errors.New("ldap_proxy requires bounded negative TTL, search bases and allowed attributes")
	}
	base, err := ldap.ParseDN(defaultString(baseDN, domainToBaseDN(domain)))
	if err != nil || len(base.RDNs) == 0 {
		return errors.New("ldap.base_dn must be a nonempty LDAP DN")
	}
	for _, raw := range p.SearchBases {
		dn, err := ldap.ParseDN(raw)
		if err != nil || len(dn.RDNs) == 0 || (!dn.EqualFold(base) && !base.AncestorOfFold(dn)) {
			return errors.New("ldap_proxy.search_bases must be within ldap.base_dn")
		}
	}
	seen := make(map[string]bool)
	for _, attribute := range p.AllowedAttributes {
		name := strings.ToLower(attribute)
		if !attributeName(name) || sensitiveAttribute(name) || seen[name] {
			return errors.New("ldap_proxy.allowed_attributes has an invalid, sensitive or duplicate attribute")
		}
		seen[name] = true
	}
	return nil
}

func validateLDAPProxyAuth(a *EffectiveAuth) error {
	if a.Mode != "single_dc" && a.Mode != "race" {
		return errors.New("ldap_proxy.auth.mode must be single_dc or race")
	}
	if a.Deadline < time.Second || a.Deadline > 30*time.Second || a.MaxDCs < 1 || a.MaxDCs > 8 || a.MaxConcurrent < 1 || a.MaxConcurrent > 4096 ||
		a.CallerRatePerSecond < 1 || a.CallerRatePerSecond > 1000 || a.AccountRatePerSecond < 1 || a.AccountRatePerSecond > 1000 {
		return errors.New("ldap_proxy.auth limits exceed supported ranges")
	}
	return ValidatePasswordCache(a.PasswordCache)
}

func attributeName(name string) bool {
	return ldappolicy.AttributeName(name)
}

func sensitiveAttribute(name string) bool {
	return ldappolicy.SensitiveAttribute(name)
}

func effectiveLogging(raw *LoggingConfig, domain string) (EffectiveLogging, error) {
	return effectiveProxyLogging(raw, domain, WindowsProxyProfile)
}

func validateEffectiveLoggingLimits(result EffectiveLogging) error {
	if result.MaxSizeMiB < 1 || result.MaxSizeMiB > 1024 || result.MaxRetainedFiles < 1 || result.MaxRetainedFiles > 1000 {
		return errors.New("logging limits exceed supported ranges")
	}
	if result.MaxQueueEvents < 1 || result.MaxQueueEvents > 65536 || result.MaxQueueBytes < 65536 || result.MaxQueueBytes > 64<<20 {
		return errors.New("logging limits exceed supported ranges")
	}
	return nil
}

func validateEffectiveSyslog(syslog SyslogConfig, result *EffectiveLogging, domain string) error {
	if result.SyslogTransport != "tcp" && result.SyslogTransport != "tls" {
		return errors.New("logging.syslog.transport must be tcp or tls")
	}
	if result.SyslogAddress == "" {
		port := "514"
		if result.SyslogTransport == "tls" {
			port = "6514"
		}
		result.SyslogAddress = net.JoinHostPort("syslog."+domain, port)
	}
	if addressErr := validateProxySyslogAddress(result.SyslogAddress); addressErr != nil {
		return addressErr
	}
	if (syslog.TLSCertificate == "") != (syslog.TLSPrivateKey == "") {
		return errors.New("logging.syslog requires both client certificate and private key")
	}
	if result.SyslogTransport != "tls" && (syslog.TLSCAFile != "" || syslog.TLSCertificate != "" || syslog.TLSPrivateKey != "") {
		return errors.New("logging.syslog TLS settings require transport: tls")
	}
	return nil
}

func effectiveProxyLogging(raw *LoggingConfig, domain, profile string) (EffectiveLogging, error) {
	cfg := LoggingConfig{}
	if raw != nil {
		cfg = *raw
	}
	syslog, file := cfg.Syslog, cfg.File
	result := EffectiveLogging{
		NativeLocalEnabled: profile == LinuxWinbindProfile,
		EventLogEnabled:    *cmp.Or(cfg.EventLog.Enabled, new(profile == WindowsProxyProfile)),
		SyslogEnabled:      *cmp.Or(syslog.Enabled, new(false)),
		SyslogTransport:    defaultString(syslog.Transport, "tcp"), SyslogAddress: syslog.Address,
		SyslogCAFile: syslog.TLSCAFile, SyslogCertFile: syslog.TLSCertificate, SyslogKeyFile: syslog.TLSPrivateKey,
		FileEnabled:      *cmp.Or(file.Enabled, new(false)),
		FilePath:         file.Path,
		MaxSizeMiB:       *cmp.Or(file.MaxSizeMiB, new(10)),
		MaxRetainedFiles: *cmp.Or(file.MaxRetainedFiles, new(7)),
		Compress:         *cmp.Or(file.Compress, new(true)),
		MaxQueueEvents:   *cmp.Or(cfg.MaxQueueEvents, new(1024)),
		MaxQueueBytes:    *cmp.Or(cfg.MaxQueueBytes, new(int64(4<<20))),
	}
	if err := validateEffectiveSyslog(syslog, &result, domain); err != nil {
		return result, err
	}
	if !result.NativeLocalEnabled && !result.EventLogEnabled && !result.FileEnabled {
		return result, errors.New("logging requires a local Event Log or file diagnostic channel")
	}
	if err := validateEffectiveLoggingLimits(result); err != nil {
		return result, err
	}
	return result, nil
}

func validateProxySyslogAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	number, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || number < 1 || number > 65535 {
		return errors.New("logging.syslog.address requires a host and port 1-65535")
	}
	ip, ipErr := netip.ParseAddr(host)
	if ipErr != nil {
		if _, domainErr := dnsDomain(host); domainErr != nil {
			return errors.New("logging.syslog.address has an invalid host")
		}
		return nil
	}
	if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.Unmap() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return errors.New("logging.syslog.address requires a unicast destination")
	}
	return nil
}

func validatePlanYAML(body []byte, c *Config) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return errors.New("invalid configuration YAML")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("configuration must be a YAML mapping")
	}
	strict := c.IsProxyProfile() || c.HasLinuxRuntimeOptions()
	profile := c.Profile()
	if strict && containsYAMLAliasOrMerge(&doc) {
		return fmt.Errorf("%s configuration does not allow YAML aliases or merges", profile)
	}
	fields := doc.Content[0].Content
	useTLSConfigured := false
	for i := 0; i < len(fields); i += 2 {
		explicitTLS, err := c.validatePlanYAMLField(fields[i].Value, fields[i+1], strict)
		if err != nil {
			return err
		}
		useTLSConfigured = useTLSConfigured || explicitTLS
	}
	if profile == WindowsProxyProfile && !useTLSConfigured {
		c.LDAP.UseTLS = defaultString(c.LDAP.Protection, "tls") != "gss_seal"
	}
	return nil
}

func containsYAMLAliasOrMerge(node *yaml.Node) bool {
	return node.Kind == yaml.AliasNode || node.Tag == "!!merge" || slices.ContainsFunc(node.Content, containsYAMLAliasOrMerge)
}

func (c *Config) validatePlanYAMLField(key string, value *yaml.Node, strict bool) (bool, error) {
	switch key {
	case "socket_path", "protocol_version":
		if c.Profile() == LinuxWinbindProfile && !c.WinbindEnabled() {
			return false, fmt.Errorf("%s requires winbind.enabled: true", key)
		}
	case "logging":
		if c.Profile() == LinuxWinbindProfile && yamlMappingHasKey(value, "eventlog") {
			return false, errors.New("logging.eventlog is unsupported on Linux")
		}
	case "kerberos":
		if err := validateYAMLBackend(value); err != nil {
			return false, err
		}
	}
	if strict || alwaysValidateYAMLField(key) {
		if err := visitPlanYAML(value, key); err != nil {
			return false, err
		}
	}
	if key == "ldap" {
		return validateYAMLTransport(value, c.IsProxyProfile())
	}
	return false, nil
}

func alwaysValidateYAMLField(key string) bool {
	switch key {
	case "runtime", "winbind", "identity_queries", "listeners", "ldap_proxy", "logging", "automount_sync":
		return true
	default:
		return false
	}
}

func yamlMappingHasKey(node *yaml.Node, key string) bool {
	if node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return true
		}
	}
	return false
}

func validateYAMLBackend(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value != "credential_backend" {
			continue
		}
		if err := visitPlanYAML(node.Content[i+1], "kerberos.credential_backend"); err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLTransport(node *yaml.Node, isProxy bool) (bool, error) {
	// Legacy LDAP alone permits a mapping alias before checking transport keys.
	if node.Kind == yaml.AliasNode && !isProxy && node.Alias != nil {
		node = node.Alias
	}
	if node.Kind != yaml.MappingNode {
		return false, errors.New("ldap must be a YAML mapping")
	}
	useTLSConfigured := false
	for i := 0; i < len(node.Content); i += 2 {
		switch key := node.Content[i].Value; key {
		case "use_tls", "protection", "tls_revocation":
			if err := visitPlanYAML(node.Content[i+1], "ldap."+key); err != nil {
				return false, err
			}
			useTLSConfigured = useTLSConfigured || key == "use_tls"
		}
	}
	return useTLSConfigured, nil
}

// Field-specific shape errors take precedence over generic checks and traversal.
func visitPlanYAML(node *yaml.Node, path string) error {
	if err := validateYAMLFieldShape(node, path); err != nil {
		return err
	}
	if node.Tag == "!!null" || node.Kind == yaml.AliasNode {
		return fmt.Errorf("%s does not allow null values or aliases", path)
	}
	switch node.Kind {
	case yaml.MappingNode:
		return visitPlanYAMLMapping(node, path)
	case yaml.SequenceNode:
		return visitPlanYAMLSequence(node, path)
	case yaml.ScalarNode:
		return validateYAMLScalar(node, path)
	case yaml.DocumentNode, yaml.AliasNode:
		return nil
	default:
		return nil
	}
}

func visitPlanYAMLMapping(node *yaml.Node, path string) error {
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		if strings.HasPrefix(path, "automount_sync") && key.Tag == "!!merge" {
			return fmt.Errorf("%s does not allow YAML merges", path)
		}
		if err := visitPlanYAML(node.Content[i+1], path+"."+key.Value); err != nil {
			return err
		}
	}
	return nil
}

func visitPlanYAMLSequence(node *yaml.Node, path string) error {
	if path == "identity_queries.endpoints" || path == "identity_queries.wins.allowed_reverse_networks" || isYAMLUIDList(path) {
		path += "[]"
	}
	for _, item := range node.Content {
		if err := visitPlanYAML(item, path); err != nil {
			return err
		}
	}
	return nil
}

func validateYAMLFieldShape(node *yaml.Node, path string) error {
	switch path {
	case "identity_queries", "identity_queries.ssh", "identity_queries.infopipe", "identity_queries.wins",
		"identity_queries.netgroups", "identity_queries.access", "identity_queries.access.ssh",
		"identity_queries.access.sudo", "identity_queries.access.infopipe", "automount_sync":
		return requireYAMLMapping(node, path)
	case "identity_queries.endpoints":
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("%s must be a YAML sequence", path)
		}
	case "identity_queries.infopipe.profile", "identity_queries.wins.server",
		"identity_queries.netgroups.schema", "identity_queries.netgroups.base_dn":
		return requireYAMLString(node, path)
	case "identity_queries.wins.allowed_reverse_networks":
		return validateYAMLNetworkList(node, path)
	case "identity_queries.endpoints[].mode":
		if !isYAMLScalar(node, "!!str") {
			return errors.New("identity_queries endpoint mode requires a quoted octal string")
		}
	case "automount_sync.allowed_mount_roots", "automount_sync.allowed_fstypes":
		if node.Kind == yaml.SequenceNode {
			return nil
		}
		fallthrough
	case "automount_sync.base_dn", "automount_sync.schema", "automount_sync.master_map":
		if !isYAMLScalar(node, "!!str") {
			return fmt.Errorf("%s requires string values", path)
		}
	case "kerberos.credential_backend":
		if !isYAMLScalar(node, "!!str") || node.Value == "" {
			return errors.New("kerberos.credential_backend must be an explicit string: keytab or sspi")
		}
	default:
		return validateYAMLQueryShape(node, path)
	}
	return nil
}

func validateYAMLQueryShape(node *yaml.Node, path string) error {
	switch {
	case isYAMLUIDList(path):
		return validateYAMLUIDList(node, path)
	case strings.HasPrefix(path, "identity_queries."):
		return validateYAMLDatabaseShape(node, path)
	default:
		return nil
	}
}

func validateYAMLDatabaseShape(node *yaml.Node, path string) error {
	for _, base := range []string{
		"identity_queries.services", "identity_queries.hosts", "identity_queries.networks",
		"identity_queries.automount", "identity_queries.ssh.users", "identity_queries.ssh.hosts",
		"identity_queries.sudo", "identity_queries.subids", "identity_queries.certificates",
	} {
		if path == base {
			return requireYAMLMapping(node, path)
		}
		if strings.HasPrefix(path, base+".") && hasYAMLDatabaseStringSuffix(path) {
			return requireYAMLString(node, path)
		}
	}
	return nil
}

func hasYAMLDatabaseStringSuffix(path string) bool {
	return strings.HasSuffix(path, ".schema") || strings.HasSuffix(path, ".base_dn") || strings.HasSuffix(path, ".master_map")
}

func requireYAMLMapping(node *yaml.Node, path string) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("%s must be a YAML mapping", path)
	}
	return nil
}

func requireYAMLString(node *yaml.Node, path string) error {
	if !isYAMLScalar(node, "!!str") {
		return fmt.Errorf("%s requires a string value", path)
	}
	return nil
}

func isYAMLScalar(node *yaml.Node, tag string) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == tag
}

func isYAMLUIDList(path string) bool {
	return strings.HasPrefix(path, "identity_queries.access.") && strings.HasSuffix(path, ".allowed_uids")
}

func validateYAMLUIDList(node *yaml.Node, path string) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s must be a YAML sequence", path)
	}
	for _, item := range node.Content {
		if !isYAMLScalar(item, "!!int") {
			return fmt.Errorf("%s requires integer UIDs", path)
		}
	}
	return nil
}

func validateYAMLNetworkList(node *yaml.Node, path string) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s requires a sequence of IPv4 CIDR strings", path)
	}
	for _, item := range node.Content {
		if !isYAMLScalar(item, "!!str") {
			return fmt.Errorf("%s requires IPv4 CIDR strings", path)
		}
	}
	return nil
}

func validateYAMLScalar(node *yaml.Node, path string) error {
	if isYAMLBooleanField(path) && node.Tag != "!!bool" {
		return fmt.Errorf("%s must be a YAML boolean", path)
	}
	if node.Tag == "!!str" && node.Value == "" && !strings.HasSuffix(path, ".path") {
		return fmt.Errorf("%s cannot be explicitly empty", path)
	}
	return nil
}

func isYAMLBooleanField(path string) bool {
	return path == "ldap.use_tls" || strings.HasSuffix(path, ".enabled") || strings.HasSuffix(path, ".trusted_local") ||
		strings.HasSuffix(path, ".cache_enabled") || strings.HasSuffix(path, ".compress")
}

func cloneValue[T any](value *T) *T {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func cloneListener(value *ListenerConfig) *ListenerConfig {
	cloned := cloneValue(value)
	if cloned != nil {
		cloned.Enabled, cloned.Port, cloned.TrustedLocal = cloneValue(value.Enabled), cloneValue(value.Port), cloneValue(value.TrustedLocal)
		cloned.Transports, cloned.AllowedClients = slices.Clone(value.Transports), slices.Clone(value.AllowedClients)
	}
	return cloned
}

func (c *Config) cloneWindows() {
	if c.Listeners != nil {
		c.Listeners = &ListenersConfig{cloneListener(c.Listeners.DNS), cloneListener(c.Listeners.Kerberos), cloneListener(c.Listeners.LDAP)}
	}
	if c.LDAPProxy != nil {
		proxy := *c.LDAPProxy
		proxy.CacheEnabled, proxy.NegativeTTL = cloneValue(proxy.CacheEnabled), cloneValue(proxy.NegativeTTL)
		proxy.SearchBases, proxy.AllowedAttributes = slices.Clone(proxy.SearchBases), slices.Clone(proxy.AllowedAttributes)
		a := &proxy.Auth
		a.Deadline, a.MaxDCs, a.MaxConcurrent = cloneValue(a.Deadline), cloneValue(a.MaxDCs), cloneValue(a.MaxConcurrent)
		a.CallerRatePerSecond, a.AccountRatePerSecond = cloneValue(a.CallerRatePerSecond), cloneValue(a.AccountRatePerSecond)
		cache := &a.PasswordCache
		cache.Enabled, cache.FreshTTL, cache.AbsoluteTTL = cloneValue(cache.Enabled), cloneValue(cache.FreshTTL), cloneValue(cache.AbsoluteTTL)
		cache.VerifierTTL = cloneValue(cache.VerifierTTL)
		cache.MaxEntries, cache.MaxBytes = cloneValue(cache.MaxEntries), cloneValue(cache.MaxBytes)
		c.LDAPProxy = &proxy
	}
	if c.Logging != nil {
		logging := *c.Logging
		logging.EventLog.Enabled, logging.Syslog.Enabled, logging.File.Enabled = cloneValue(logging.EventLog.Enabled), cloneValue(logging.Syslog.Enabled), cloneValue(logging.File.Enabled)
		logging.File.MaxSizeMiB, logging.File.MaxRetainedFiles, logging.File.Compress = cloneValue(logging.File.MaxSizeMiB), cloneValue(logging.File.MaxRetainedFiles), cloneValue(logging.File.Compress)
		logging.MaxQueueEvents, logging.MaxQueueBytes = cloneValue(logging.MaxQueueEvents), cloneValue(logging.MaxQueueBytes)
		c.Logging = &logging
	}
}

// ResolveWindowsPrincipal requires Windows proxy policy before resolving
// principal metadata through the shared proxy selector.
func (c *Config) ResolveWindowsPrincipal(shortName string, entries []keytabutil.EntryMetadata) (*Config, keytabutil.Selection, error) {
	if _, err := c.EffectiveWindowsSettings(); err != nil {
		return nil, keytabutil.Selection{}, err
	}
	return c.ResolveProxyPrincipal(shortName, entries)
}

// ResolveProxyPrincipal selects from supplied keytab metadata and returns a
// configuration snapshot, preserving hostname or join-metadata provenance.
func (c *Config) ResolveProxyPrincipal(shortName string, entries []keytabutil.EntryMetadata) (*Config, keytabutil.Selection, error) {
	if c == nil {
		return nil, keytabutil.Selection{}, errors.New("configuration is required")
	}
	if err := c.RequireCredentialBackend(); err != nil {
		return nil, keytabutil.Selection{}, err
	}
	if _, err := c.EffectiveProxySettings(); err != nil {
		return nil, keytabutil.Selection{}, err
	}
	if c.Kerberos == nil {
		return nil, keytabutil.Selection{}, errors.New("proxy principal selection requires kerberos configuration")
	}
	selection, err := keytabutil.SelectPrincipal(entries, c.Kerberos.Principal, shortName, strings.ToUpper(strings.TrimSuffix(c.Domain.DNSDomain, ".")))
	if err != nil {
		return nil, keytabutil.Selection{}, fmt.Errorf("select proxy keytab principal: %w", err)
	}
	switch source := c.principalSelection.Source; source {
	case "hostname", "join_metadata":
		selection.Source = source
	}
	resolved := c.snapshotRequired()
	resolved.Kerberos.Principal = selection.Principal
	resolved.principalSelection = selection
	return resolved, selection, nil
}
