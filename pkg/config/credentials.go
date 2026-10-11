package config

import "github.com/otuschhoff/adbind/pkg/credentialbackend"

func (c *Config) CredentialBackend() credentialbackend.Kind {
	if c != nil && c.Kerberos != nil && c.Kerberos.CredentialBackend != "" {
		return credentialbackend.Kind(c.Kerberos.CredentialBackend)
	}
	return credentialbackend.Keytab
}

func (c *Config) RequireCredentialBackend() error {
	if err := c.validateProfile(); err != nil {
		return err
	}
	return credentialbackend.RequireAvailable(c.CredentialBackend())
}

func (c *Config) MachineIdentity() credentialbackend.Identity {
	identity := credentialbackend.Identity{Backend: c.CredentialBackend()}
	if c != nil && c.Kerberos != nil {
		identity.Principal = c.Kerberos.Principal
	}
	return identity
}
