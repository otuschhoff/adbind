// Package windowsinstall plans and manages bounded adbind installations on Windows.
package windowsinstall

import (
	"errors"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
)

func validateStoredCredentials(identity *credentialbackend.Identity) error {
	if identity == nil {
		return nil
	}
	if identity.Backend == "" || identity.Principal == "" {
		return errors.New("installation credential ownership requires an explicit backend and principal")
	}
	return credentialbackend.RequireAvailable(identity.Backend)
}

func validateCredentialManifest(identity *credentialbackend.Identity, cfg *config.Config) error {
	if err := validateStoredCredentials(identity); err != nil {
		return err
	}
	if err := cfg.RequireCredentialBackend(); err != nil {
		return err
	}
	if identity != nil && *identity != cfg.MachineIdentity() {
		return errors.New("managed credential backend or identity differs from installation ownership")
	}
	return nil
}
