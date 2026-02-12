// Package config provides configuration management for the adbind service.
// It handles loading and validating configuration from YAML files.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config represents the complete application configuration.
// It includes socket path, LDAP settings, and domain information.
type Config struct {
	SocketPath string       `yaml:"socket_path"`
	LDAP       LDAPConfig   `yaml:"ldap"`
	Domain     DomainConfig `yaml:"domain"`
}

// LDAPConfig holds LDAP server connection settings and credentials.
type LDAPConfig struct {
	Server       string `yaml:"server"`
	BindDN       string `yaml:"bind_dn"`
	BindPassword string `yaml:"bind_password"`
	BaseDN       string `yaml:"base_dn"`
	UseTLS       bool   `yaml:"use_tls"`
}

// DomainConfig holds Active Directory domain identification settings.
type DomainConfig struct {
	Name      string `yaml:"name"`
	DNSDomain string `yaml:"dns_domain"`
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

	return &config, nil
}

// Validate checks if the configuration contains all required fields.
// It returns an error if any required field is missing or invalid.
func (c *Config) Validate() error {
	if c.LDAP.Server == "" {
		return fmt.Errorf("LDAP server is required")
	}
	if c.LDAP.BindDN == "" {
		return fmt.Errorf("LDAP bind DN is required")
	}
	if c.LDAP.BaseDN == "" {
		return fmt.Errorf("LDAP base DN is required")
	}
	if c.Domain.Name == "" {
		return fmt.Errorf("domain name is required")
	}
	return nil
}
