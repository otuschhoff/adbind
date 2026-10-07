package config

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func (c *Config) LDAPTrust() *ldaptransport.Trust { return c.ldapTrust }

func (c *Config) WithLDAPTrust(trust *ldaptransport.Trust) *Config {
	snapshot := c.Snapshot()
	snapshot.ldapTrust = trust
	return snapshot
}

func (c *Config) validateTLSRevocation() error {
	switch c.LDAP.TLSRevocation {
	case "", "none", "strict":
		return nil
	default:
		return fmt.Errorf("ldap.tls_revocation must be none or strict")
	}
}
