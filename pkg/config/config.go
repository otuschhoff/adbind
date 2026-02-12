// Package config provides configuration management for the adbind service.
// It handles loading and validating configuration from YAML files.
package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config represents the complete application configuration.
// It includes socket path, LDAP settings, and domain information.
type Config struct {
	SocketPath      string       `yaml:"socket_path"`
	ProtocolVersion int          `yaml:"protocol_version"` // Winbind protocol version (32-33, default 33)
	LDAP            LDAPConfig   `yaml:"ldap"`
	Domain          DomainConfig `yaml:"domain"`
}

// LDAPConfig holds LDAP server connection settings and credentials.
// Server and BaseDN are optional and auto-discovered from domain if not provided.
type LDAPConfig struct {
	Server       string `yaml:"server"` // Optional: auto-discovered via DNS SRV if not set
	BindDN       string `yaml:"bind_dn"`
	BindPassword string `yaml:"bind_password"`
	BaseDN       string `yaml:"base_dn"` // Optional: auto-generated from dns_domain if not set
	UseTLS       bool   `yaml:"use_tls"`
}

// DomainConfig holds Active Directory domain identification settings.
// DNSDomain is required - all other settings can be auto-discovered.
type DomainConfig struct {
	Name      string `yaml:"name"`       // Optional: defaults to uppercase dns_domain
	DNSDomain string `yaml:"dns_domain"` // Required: AD DNS domain (e.g., example.com)
}

// LoadConfig loads and parses configuration from a YAML file.
// It returns an error if the file cannot be read or parsed.
// Default values are set for optional fields (e.g., socket_path).
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %v", err)
	}

	var config Config
	err = yaml.Unmarshal(data, &config)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file: %v", err)
	}

	// Set defaults
	if config.SocketPath == "" {
		config.SocketPath = "/var/run/samba/winbindd/pipe"
	}

	// Set default protocol version (33 = Samba 4.17+)
	if config.ProtocolVersion == 0 {
		config.ProtocolVersion = 33
	}

	// Auto-generate domain name from DNS domain if not set
	if config.Domain.Name == "" && config.Domain.DNSDomain != "" {
		config.Domain.Name = strings.ToUpper(strings.Split(config.Domain.DNSDomain, ".")[0])
	}

	// Auto-generate base DN from DNS domain if not set
	if config.LDAP.BaseDN == "" && config.Domain.DNSDomain != "" {
		config.LDAP.BaseDN = domainToBaseDN(config.Domain.DNSDomain)
	}

	return &config, nil
}

// Validate checks if the configuration contains all required fields.
// It returns an error if any required field is missing or invalid.
// Only dns_domain and bind credentials are required; server and base_dn are auto-discovered.
func (c *Config) Validate() error {
	if c.Domain.DNSDomain == "" {
		return fmt.Errorf("domain dns_domain is required")
	}
	if c.LDAP.BindDN == "" {
		return fmt.Errorf("LDAP bind_dn is required")
	}
	if c.LDAP.BindPassword == "" {
		return fmt.Errorf("LDAP bind_password is required")
	}
	// Validate protocol version range (32-33 for Samba 4.16.10 to latest)
	if c.ProtocolVersion < 32 || c.ProtocolVersion > 33 {
		return fmt.Errorf("protocol_version must be between 32 and 33 (got %d)", c.ProtocolVersion)
	}
	return nil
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
