package adpkivalidator

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pki"
)

const (
	defaultPollInterval      = 2 * time.Second
	defaultFallbackInterval  = 60 * time.Second
	defaultErrorBackoff      = 10 * time.Second
	defaultTemplateRefresh   = 15 * time.Minute
	defaultRPCTimeout        = 15 * time.Second
	maxValidatorConfigBytes  = 256 * 1024
	defaultServiceName       = "adpki-validator"
	defaultEventWatchChannel = "Security"
	defaultEventWatchID      = 4886

	credSourceAuto   = "auto"
	credSourceSSPI   = "sspi"
	credSourceKeytab = "keytab"
	credSourceCCache = "ccache"

	modeAuto  = "auto"
	modeTrue  = "true"
	modeFalse = "false"

	logFormatText = "text"
	logFormatJSON = "json"

	syslogTransportTLS = "tls"
	syslogTransportTCP = "tcp"

	osWindows = "windows"

	joinedDomainPlaceholder = "<joinedDomain>"
)

// Config holds the complete standalone configuration for adpki-validator.
type Config struct {
	CA      CAConfig      `yaml:"ca"`
	AD      ADConfig      `yaml:"ad"`
	Policy  PolicyConfig  `yaml:"policy"`
	Poll    PollConfig    `yaml:"poll"`
	Logging LoggingConfig `yaml:"logging"`
}

// CAConfig configures the target Enterprise CA connection (MS-CSRA).
type CAConfig struct {
	Host    string        `yaml:"host"`
	Name    string        `yaml:"name"`
	SPN     string        `yaml:"spn"`
	Auth    string        `yaml:"auth"`
	Level   string        `yaml:"level"`
	Timeout time.Duration `yaml:"timeout"`
}

// ADConfig configures Kerberos/SSPI authentication and Active Directory queries.
// Source accepts "auto" (default: SSPI-first on Windows, keytab/ccache on Linux),
// "sspi", "keytab", or "ccache".
type ADConfig struct {
	Source    string `yaml:"source"`
	Domain    string `yaml:"domain"`
	KRB5Conf  string `yaml:"krb5_conf"`
	Keytab    string `yaml:"keytab"`
	CCache    string `yaml:"ccache"`
	Principal string `yaml:"principal"`
}

// PolicyConfig controls which templates are validated and how SPNs map to SANs.
type PolicyConfig struct {
	Templates                     []string `yaml:"templates"`
	AllowedDomains                []string `yaml:"allowed_domains"`
	AllowedServiceClasses         []string `yaml:"allowed_service_classes"`
	IncludeAdditionalDNSHostNames bool     `yaml:"include_additional_dns_hostnames"`
	RequireCNInAllowed            bool     `yaml:"require_cn_in_allowed"`
	VerifyDNS                     bool     `yaml:"verify_dns"`
	DenyInvalid                   *bool    `yaml:"deny_invalid"`
	DryRun                        bool     `yaml:"dry_run"`
}

// PollConfig controls queue polling, event-driven wake-up, batching, and reconnect backoff.
type PollConfig struct {
	Interval         time.Duration    `yaml:"interval"`
	FallbackInterval time.Duration    `yaml:"fallback_interval"`
	ErrorBackoff     time.Duration    `yaml:"error_backoff"`
	BatchLimit       uint32           `yaml:"batch_limit"`
	TemplateRefresh  time.Duration    `yaml:"template_refresh"`
	EventWatch       EventWatchConfig `yaml:"event_watch"`
}

// EventWatchConfig configures event-driven wake-up subscriptions.
// On Windows, subscribes to AD CS Security Event ID 4886 via wevtapi.dll
// EvtSubscribe; on Linux, SIGUSR1 always triggers an immediate wake-up.
type EventWatchConfig struct {
	Enabled string `yaml:"enabled"`
	Channel string `yaml:"channel"`
	EventID uint32 `yaml:"event_id"`
}

// LoggingConfig configures structured slog output, native OS logging
// (systemd journald on Linux, Windows Event Log on Windows), and optional
// RFC 5424 TCP/TLS syslog forwarding.
type LoggingConfig struct {
	Level    string              `yaml:"level"`
	Format   string              `yaml:"format"`
	Journal  string              `yaml:"journal"`
	EventLog EventLogConfig      `yaml:"eventlog"`
	Syslog   SyslogLoggingConfig `yaml:"syslog"`
}

// EventLogConfig configures native Windows Event Log output.
type EventLogConfig struct {
	Enabled string `yaml:"enabled"`
	Source  string `yaml:"source"`
}

// SyslogLoggingConfig configures optional remote RFC 5424 TCP/TLS syslog output.
type SyslogLoggingConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Address   string `yaml:"address"`
	Transport string `yaml:"transport"`
	CAFile    string `yaml:"ca_file"`
	Hostname  string `yaml:"hostname"`
}

// LoadConfig reads, decodes, applies defaults to, and validates a YAML config file.
func LoadConfig(path string) (Config, error) {
	f, err := os.Open(path) //nolint:gosec // Config file path explicitly provided by operator.
	if err != nil {
		return Config{}, fmt.Errorf("open config %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return Config{}, fmt.Errorf("stat config %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return Config{}, fmt.Errorf("config %q must be a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxValidatorConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	defer clear(data)
	if len(data) > maxValidatorConfigBytes {
		return Config{}, fmt.Errorf("config file %q exceeds %d bytes", path, maxValidatorConfigBytes)
	}
	return ParseConfig(data)
}

// ParseConfig decodes YAML bytes into a validated Config with defaults applied.
func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config YAML: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("config file must contain a single YAML document")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ApplyDefaults populates omitted optional fields with safe production defaults.
func (c *Config) ApplyDefaults() {
	if c == nil {
		return
	}
	c.CA.Auth = cmp.Or(strings.TrimSpace(c.CA.Auth), string(pki.AuthKerberos))
	c.CA.Level = cmp.Or(strings.TrimSpace(c.CA.Level), string(pki.AuthLevelPrivacy))
	c.CA.Timeout = cmp.Or(c.CA.Timeout, defaultRPCTimeout)

	c.AD.Source = cmp.Or(strings.ToLower(strings.TrimSpace(c.AD.Source)), credSourceAuto)
	c.AD.Domain = strings.TrimSpace(c.AD.Domain)
	c.AD.KRB5Conf = strings.TrimSpace(c.AD.KRB5Conf)
	c.AD.Keytab = strings.TrimSpace(c.AD.Keytab)
	c.AD.CCache = strings.TrimSpace(c.AD.CCache)
	c.AD.Principal = strings.TrimSpace(c.AD.Principal)

	c.Poll.Interval = cmp.Or(c.Poll.Interval, defaultPollInterval)
	c.Poll.FallbackInterval = cmp.Or(c.Poll.FallbackInterval, defaultFallbackInterval)
	c.Poll.ErrorBackoff = cmp.Or(c.Poll.ErrorBackoff, defaultErrorBackoff)
	c.Poll.BatchLimit = cmp.Or(c.Poll.BatchLimit, pki.DefaultValidatorBatchLimit)
	c.Poll.TemplateRefresh = cmp.Or(c.Poll.TemplateRefresh, defaultTemplateRefresh)
	c.Poll.EventWatch.Enabled = cmp.Or(strings.ToLower(strings.TrimSpace(c.Poll.EventWatch.Enabled)), modeAuto)
	c.Poll.EventWatch.Channel = cmp.Or(strings.TrimSpace(c.Poll.EventWatch.Channel), defaultEventWatchChannel)
	c.Poll.EventWatch.EventID = cmp.Or(c.Poll.EventWatch.EventID, uint32(defaultEventWatchID))

	if c.Policy.DenyInvalid == nil {
		deny := true
		c.Policy.DenyInvalid = &deny
	}

	c.Logging.Level = cmp.Or(strings.ToLower(strings.TrimSpace(c.Logging.Level)), "info")
	c.Logging.Format = cmp.Or(strings.ToLower(strings.TrimSpace(c.Logging.Format)), logFormatText)
	c.Logging.Journal = cmp.Or(strings.ToLower(strings.TrimSpace(c.Logging.Journal)), modeAuto)
	c.Logging.EventLog.Enabled = cmp.Or(strings.ToLower(strings.TrimSpace(c.Logging.EventLog.Enabled)), modeAuto)
	c.Logging.EventLog.Source = cmp.Or(strings.TrimSpace(c.Logging.EventLog.Source), defaultServiceName)
	c.Logging.Syslog.Address = strings.TrimSpace(c.Logging.Syslog.Address)
	c.Logging.Syslog.Transport = cmp.Or(strings.ToLower(strings.TrimSpace(c.Logging.Syslog.Transport)), syslogTransportTLS)
	c.Logging.Syslog.CAFile = strings.TrimSpace(c.Logging.Syslog.CAFile)
	c.Logging.Syslog.Hostname = strings.TrimSpace(c.Logging.Syslog.Hostname)
}

// Validate checks that required fields are present and well-formed.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("configuration is required")
	}
	if _, err := pki.ParseAuthProvider(c.CA.Auth); err != nil {
		return fmt.Errorf("invalid ca.auth: %w", err)
	}
	lvl, err := pki.ParseAuthLevel(c.CA.Level)
	if err != nil {
		return fmt.Errorf("invalid ca.level: %w", err)
	}
	if lvl == pki.AuthLevelConnect {
		return errors.New("ca.level \"connect\" is not permitted for the validator daemon (use \"privacy\" or \"integrity\")")
	}
	if len(c.Policy.Templates) == 0 {
		return errors.New("policy.templates must list at least one certificate template CN or OID")
	}
	if adErr := c.AD.Validate(); adErr != nil {
		return adErr
	}
	if c.Poll.Interval <= 0 {
		return errors.New("poll.interval must be positive")
	}
	if c.Poll.FallbackInterval <= 0 {
		return errors.New("poll.fallback_interval must be positive")
	}
	if c.Poll.ErrorBackoff <= 0 {
		return errors.New("poll.error_backoff must be positive")
	}
	if err := c.Poll.EventWatch.Validate(); err != nil {
		return err
	}
	return c.Logging.Validate()
}

// Validate checks event watch settings.
func (e EventWatchConfig) Validate() error {
	if err := validateTriState("poll.event_watch.enabled", e.Enabled); err != nil {
		return err
	}
	if strings.ContainsAny(e.Channel, "<>&\"'\x00\r\n") {
		return fmt.Errorf("invalid poll.event_watch.channel %q", e.Channel)
	}
	if e.EventID == 0 {
		return errors.New("poll.event_watch.event_id must be positive")
	}
	return nil
}

// Validate checks credential source selection and mutual-exclusivity rules.
func (a ADConfig) Validate() error {
	src := strings.ToLower(strings.TrimSpace(a.Source))
	hasKeytab := strings.TrimSpace(a.Keytab) != ""
	hasCCache := strings.TrimSpace(a.CCache) != ""

	switch src {
	case "", credSourceAuto:
		if hasKeytab && hasCCache {
			return errors.New("ad.keytab and ad.ccache cannot both be set when ad.source is auto")
		}
		return nil
	case credSourceSSPI:
		if hasKeytab || hasCCache {
			return errors.New("ad.source \"sspi\" cannot be combined with ad.keytab or ad.ccache")
		}
		return nil
	case credSourceKeytab:
		if hasCCache {
			return errors.New("ad.source \"keytab\" cannot be combined with ad.ccache")
		}
		return nil
	case credSourceCCache:
		if hasKeytab {
			return errors.New("ad.source \"ccache\" cannot be combined with ad.keytab")
		}
		return nil
	default:
		return fmt.Errorf("unsupported ad.source %q (want auto, sspi, keytab, or ccache)", a.Source)
	}
}

// resolveAllowedDomains expands omitted policy.allowed_domains or
// <joinedDomain>/"auto" placeholders using the discovered AD DNS domain.
func resolveAllowedDomains(configured []string, joinedDomain string) ([]string, error) {
	joined := normalizeDomainToken(joinedDomain)
	if len(configured) == 0 {
		if joined == "" {
			return nil, errors.New("policy.allowed_domains is empty and joined AD DNS domain could not be auto-discovered (set policy.allowed_domains or ad.domain)")
		}
		return []string{joined}, nil
	}

	seen := make(map[string]struct{}, len(configured))
	out := make([]string, 0, len(configured))
	for _, raw := range configured {
		item, err := expandAllowedDomainEntry(raw, joined)
		if err != nil {
			return nil, err
		}
		if item == "" {
			continue
		}
		if _, exists := seen[item]; !exists {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("policy.allowed_domains resolved to an empty list")
	}
	return out, nil
}

func expandAllowedDomainEntry(raw, joined string) (string, error) {
	item := strings.TrimSpace(raw)
	if item == "" {
		return "", nil
	}
	if strings.EqualFold(item, joinedDomainPlaceholder) || strings.EqualFold(item, modeAuto) {
		if joined == "" {
			return "", fmt.Errorf("policy.allowed_domains contains %q but joined AD DNS domain could not be auto-discovered (set ad.domain)", raw)
		}
		return joined, nil
	}
	return normalizeDomainToken(item), nil
}

func normalizeDomainToken(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(raw), "."), "."))
}

// Validate checks logging level, format, native mode toggles, and syslog settings.
func (l LoggingConfig) Validate() error {
	if _, err := parseSlogLevel(l.Level); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(l.Format)) {
	case "", logFormatText, logFormatJSON:
	default:
		return fmt.Errorf("unsupported logging.format %q (want text or json)", l.Format)
	}
	if err := validateTriState("logging.journal", l.Journal); err != nil {
		return err
	}
	if err := validateTriState("logging.eventlog.enabled", l.EventLog.Enabled); err != nil {
		return err
	}
	if !l.Syslog.Enabled {
		return nil
	}
	if _, err := logging.ValidateSyslogAddress(l.Syslog.Address); err != nil {
		return fmt.Errorf("invalid logging.syslog.address: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(l.Syslog.Transport)) {
	case "", syslogTransportTLS:
	case syslogTransportTCP:
		if strings.TrimSpace(l.Syslog.CAFile) != "" {
			return errors.New("logging.syslog.ca_file cannot be set when logging.syslog.transport is tcp")
		}
	default:
		return fmt.Errorf("unsupported logging.syslog.transport %q (want tcp or tls)", l.Syslog.Transport)
	}
	return nil
}

func validateTriState(field, value string) error {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", modeAuto, modeTrue, modeFalse:
		return nil
	default:
		return fmt.Errorf("unsupported %s %q (want auto, true, or false)", field, value)
	}
}

// DenyInvalidEnabled returns the effective policy.deny_invalid boolean.
func (c *Config) DenyInvalidEnabled() bool {
	if c == nil || c.Policy.DenyInvalid == nil {
		return true
	}
	return *c.Policy.DenyInvalid
}
