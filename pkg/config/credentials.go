package config

import "github.com/otuschhoff/adbind/pkg/credentialbackend"

// CredentialBackend returns the configured kind verbatim, defaulting to keytab
// for an omitted setting or nil receiver; it does not validate availability.
func (c *Config) CredentialBackend() credentialbackend.Kind {
	if c != nil && c.Kerberos != nil && c.Kerberos.CredentialBackend != "" {
		return credentialbackend.Kind(c.Kerberos.CredentialBackend)
	}
	return credentialbackend.Keytab
}

// RequireCredentialBackend checks profile policy and backend availability
// without loading credentials or authenticating to the domain.
func (c *Config) RequireCredentialBackend() error {
	if err := c.validateProfile(); err != nil {
		return err
	}
	return credentialbackend.RequireAvailable(c.CredentialBackend())
}

// MachineIdentity exposes backend/principal metadata, not credential material;
// a nil receiver yields the default backend with an empty principal.
func (c *Config) MachineIdentity() credentialbackend.Identity {
	identity := credentialbackend.Identity{Backend: c.CredentialBackend()}
	if c != nil && c.Kerberos != nil {
		identity.Principal = c.Kerberos.Principal
	}
	return identity
}
