package krb5

import (
	"context"
	"errors"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

// MachineSecurityContext retains the established LDAP transport contract.
// Its caller owns DeleteSecContext, including on failed negotiation.
type MachineSecurityContext interface {
	ldaptransport.SealingClient
	RequireConfidentiality() error
}

// NewMachineContextService creates an operation-owned credential service.
// Unsupported backends are rejected before any credentials are acquired.
func NewMachineContextService(ctx context.Context, backend credentialbackend.Kind, cfg Config, kdcOverride string) (*Service, error) {
	if err := credentialbackend.RequireAvailable(backend); err != nil {
		return nil, err
	}
	if cfg.Keytab == "" || cfg.Principal == "" {
		return nil, errors.New("keytab machine credentials require a keytab and principal")
	}
	return NewContextService(ctx, cfg, kdcOverride), nil
}

func (s *Service) MachineSecurityContext(spn string) (MachineSecurityContext, error) {
	client, err := s.GetGSSAPIClient(spn)
	if err != nil {
		return nil, err
	}
	return client, nil
}
