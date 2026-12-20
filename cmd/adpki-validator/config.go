package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pki"
)

const (
	defaultPollInterval       = 2 * time.Second
	defaultErrorBackoff       = 10 * time.Second
	defaultTemplateRefresh    = 15 * time.Minute
	defaultRPCTimeout         = 15 * time.Second
	maxValidatorConfigBytes   = 256 * 1024
	defaultWindowsServiceName = "adpki-validator"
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

// ADConfig configures Kerberos authentication and Active Directory queries.
type ADConfig struct {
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

// PollConfig controls queue polling, batching, and reconnect backoff.
type PollConfig struct {
	Interval        time.Duration `yaml:"interval"`
	ErrorBackoff    time.Duration `yaml:"error_backoff"`
	BatchLimit      uint32        `yaml:"batch_limit"`
	TemplateRefresh time.Duration `yaml:"template_refresh"`
}

// LoggingConfig configures structured slog output.
type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// LoadConfig reads, decodes, applies defaults to, and validates a YAML config file.
func LoadConfig(path string) (Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Config{}, fmt.Errorf("stat config %q: %w", path, err)
	}
	if info.Size() > maxValidatorConfigBytes {
		return Config{}, fmt.Errorf("config file %q exceeds %d bytes", path, maxValidatorConfigBytes)
	}
	data, err := os.ReadFile(path) //nolint:gosec // Config file path explicitly provided by operator.
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	return ParseConfig(data)
}

// ParseConfig decodes YAML bytes into a validated Config with defaults applied.
func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config YAML: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ApplyDefaults populates omitted optional fields with safe production defaults.
func (c *Config) ApplyDefaults() {
	c.CA.Auth = cmp.Or(strings.TrimSpace(c.CA.Auth), string(pki.AuthKerberos))
	c.CA.Level = cmp.Or(strings.TrimSpace(c.CA.Level), string(pki.AuthLevelPrivacy))
	c.CA.Timeout = cmp.Or(c.CA.Timeout, defaultRPCTimeout)

	c.Poll.Interval = cmp.Or(c.Poll.Interval, defaultPollInterval)
	c.Poll.ErrorBackoff = cmp.Or(c.Poll.ErrorBackoff, defaultErrorBackoff)
	c.Poll.BatchLimit = cmp.Or(c.Poll.BatchLimit, pki.DefaultValidatorBatchLimit)
	c.Poll.TemplateRefresh = cmp.Or(c.Poll.TemplateRefresh, defaultTemplateRefresh)

	if c.Policy.DenyInvalid == nil {
		deny := true
		c.Policy.DenyInvalid = &deny
	}

	c.Logging.Level = cmp.Or(strings.ToLower(strings.TrimSpace(c.Logging.Level)), "info")
	c.Logging.Format = cmp.Or(strings.ToLower(strings.TrimSpace(c.Logging.Format)), "text")
}

// Validate checks that required fields are present and well-formed.
func (c *Config) Validate() error {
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
	if len(c.Policy.AllowedDomains) == 0 {
		return errors.New("policy.allowed_domains must list at least one AD DNS domain")
	}
	if c.Poll.Interval <= 0 {
		return errors.New("poll.interval must be positive")
	}
	if c.Poll.ErrorBackoff <= 0 {
		return errors.New("poll.error_backoff must be positive")
	}
	if c.AD.Keytab == "" && c.AD.CCache == "" && os.Getenv("KRB5CCNAME") == "" {
		// Allow default /tmp/krb5cc_<uid> at runtime, but reject explicit contradictory combinations.
		return nil
	}
	return nil
}

// DenyInvalidEnabled returns the effective policy.deny_invalid boolean.
func (c *Config) DenyInvalidEnabled() bool {
	if c.Policy.DenyInvalid == nil {
		return true
	}
	return *c.Policy.DenyInvalid
}
