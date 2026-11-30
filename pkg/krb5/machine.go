package krb5

import (
	"context"
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// MachineSecurityContext retains the established LDAP transport contract.
// Its caller owns DeleteSecContext, including on failed negotiation.
type MachineSecurityContext interface {
	ldaptransport.SealingClient
	RequireConfidentiality() error
}

// NewMachineService owns one application generation's shared SDK credential
// cache. Operations supply their own contexts; Shutdown owns the final drain.
func NewMachineService(appLogger *logging.Logger, backend credentialbackend.Kind, cfg Config, kdcOverride string) (*Service, error) {
	return (&Owner{logger: appLogger}).NewMachineService(backend, cfg, kdcOverride)
}

// NewMachineService creates a generation-owned service using this owner's topology.
func (o *Owner) NewMachineService(backend credentialbackend.Kind, cfg Config, kdcOverride string) (*Service, error) {
	if err := credentialbackend.RequireAvailable(backend); err != nil {
		return nil, fmt.Errorf("create machine credential service: %w", err)
	}
	if cfg.Keytab == "" || cfg.Principal == "" {
		return nil, errors.New("keytab machine credentials require a keytab and principal")
	}
	ctx, cancel := context.WithCancel(context.Background())
	return o.newOwnedService(ctx, cancel, cfg, kdcOverride), nil
}

// ValidateMachineConfig prevents a borrowed owner from silently authenticating
// with another generation's identity or endpoint policy.
func (s *Service) ValidateMachineConfig(cfg Config, kdcOverride string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.hasClientCfg || s.clientCfg.Keytab != cfg.Keytab ||
		s.clientCfg.Principal != cfg.Principal || s.clientCfg.DNSDomain != cfg.DNSDomain ||
		s.clientCfg.ServiceSPN != cfg.ServiceSPN || s.kdcOverride != kdcOverride {
		return fmt.Errorf("machine credential owner does not match LDAP configuration")
	}
	return nil
}

// NewMachineContextService creates an operation-owned credential service.
// Unsupported backends are rejected before any credentials are acquired.
func NewMachineContextService(ctx context.Context, appLogger *logging.Logger, backend credentialbackend.Kind, cfg Config, kdcOverride string) (*Service, error) {
	return (&Owner{logger: appLogger}).NewMachineContextService(ctx, backend, cfg, kdcOverride)
}

// NewMachineContextService creates a bounded machine service using this owner's topology.
func (o *Owner) NewMachineContextService(ctx context.Context, backend credentialbackend.Kind, cfg Config, kdcOverride string) (*Service, error) {
	if err := credentialbackend.RequireAvailable(backend); err != nil {
		return nil, fmt.Errorf("create operation-scoped machine credential service: %w", err)
	}
	if cfg.Keytab == "" || cfg.Principal == "" {
		return nil, errors.New("keytab machine credentials require a keytab and principal")
	}
	return o.NewContextService(ctx, cfg, kdcOverride), nil
}

// MachineSecurityContext creates a machine LDAP security context for spn.
func (s *Service) MachineSecurityContext(spn string) (*GSSAPIClient, error) {
	return s.MachineSecurityContextContext(s.requestContext(), spn)
}

// MachineSecurityContextContext creates a machine LDAP security context within ctx.
func (s *Service) MachineSecurityContextContext(ctx context.Context, spn string) (*GSSAPIClient, error) {
	return s.GetGSSAPIClientContext(ctx, spn)
}
