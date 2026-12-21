package config

import (
	"errors"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

// LDAPTrust returns the cached trust pointer, which may be nil; it does not
// construct trust or read CA files.
func (c *Config) LDAPTrust() *ldaptransport.Trust {
	if c == nil {
		return nil
	}
	return c.ldapTrust
}

// WithLDAPTrust returns a configuration snapshot sharing the supplied trust
// pointer rather than cloning it. The receiver must be nonnil.
func (c *Config) WithLDAPTrust(trust *ldaptransport.Trust) *Config {
	snapshot := c.snapshotRequired()
	snapshot.ldapTrust = trust
	return snapshot
}

func (c *Config) validateTLSRevocation() error {
	switch c.LDAP.TLSRevocation {
	case "", "none", "strict":
		return nil
	default:
		return errors.New("ldap.tls_revocation must be none or strict")
	}
}
