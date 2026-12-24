package adclient

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

// PinClient is the subset of [*Client] required by [ControllerPin].
// [*Client] implements PinClient directly.
type PinClient interface {
	QueryWithProvenance(context.Context, SearchRequest, SearchOptions) ([]Entry, EndpointProvenance, error)
	Mutate(context.Context, MutationRequest) (MutationResult, EndpointProvenance, error)
	ReadProfile() ReadProfile
	Close(context.Context) error
}

// Sentinel errors returned by [ControllerPin].
var (
	// ErrPinUnreachable indicates that the pinned controller could not be
	// reached before a protected connection was established.
	ErrPinUnreachable = errors.New("adclient: pinned controller unreachable")

	// ErrPinProvenance indicates that a query or mutation did not execute on
	// the expected explicit endpoint and locked ConnectionID.
	ErrPinProvenance = errors.New("adclient: pinned controller provenance mismatch")

	// ErrPinRoleMismatch indicates that the controller's observed directory
	// service role (writable vs RODC) disagreed with the expected role.
	ErrPinRoleMismatch = errors.New("adclient: pinned controller role mismatch")
)

// ControllerPin wraps a [PinClient] targeting one explicit domain controller
// endpoint and enforces single-connection provenance across every query and
// mutation. It implements [directory.Querier].
type ControllerPin struct {
	client       PinClient
	endpoint     string
	connectionID atomic.Uint64
}

// NewControllerPin wraps client with single-connection provenance enforcement
// for endpointAddress (for example endpoint.Address()).
func NewControllerPin(client PinClient, endpointAddress string) *ControllerPin {
	return &ControllerPin{client: client, endpoint: endpointAddress}
}

// OpenControllerPin constructs an explicit-endpoint [*Client] from opts and
// wraps it in a [ControllerPin]. opts.Endpoint must be non-nil.
func OpenControllerPin(opts Options) (*ControllerPin, error) {
	if opts.Endpoint == nil {
		return nil, errors.New("adclient: OpenControllerPin requires an explicit Endpoint")
	}
	client, err := New(opts)
	if err != nil {
		return nil, err
	}
	return NewControllerPin(client, opts.Endpoint.Address()), nil
}

// Close closes the underlying client.
func (p *ControllerPin) Close(ctx context.Context) error {
	if p == nil || p.client == nil {
		return nil
	}
	if err := p.client.Close(ctx); err != nil {
		return fmt.Errorf("close pinned controller %q: %w", p.endpoint, err)
	}
	return nil
}

// ReadProfile returns the underlying client's read profile.
func (p *ControllerPin) ReadProfile() ReadProfile {
	if p == nil || p.client == nil {
		return DefaultReadProfile()
	}
	return p.client.ReadProfile()
}

// ConnectionID returns the locked ConnectionID, or 0 before the first query.
func (p *ControllerPin) ConnectionID() ConnectionID {
	if p == nil {
		return 0
	}
	return ConnectionID(p.connectionID.Load())
}

// Endpoint returns the expected explicit endpoint address.
func (p *ControllerPin) Endpoint() string {
	if p == nil {
		return ""
	}
	return p.endpoint
}

// SameEndpoint reports whether provenance came from the pinned explicit endpoint.
func (p *ControllerPin) SameEndpoint(provenance EndpointProvenance) bool {
	return p != nil && provenance.Source == EndpointExplicit && provenance.Endpoint.Address() == p.endpoint
}

// SameConnection reports whether provenance came from the pinned explicit
// endpoint on the already-locked ConnectionID.
func (p *ControllerPin) SameConnection(provenance EndpointProvenance) bool {
	if !p.SameEndpoint(provenance) {
		return false
	}
	locked := ConnectionID(p.connectionID.Load())
	return locked != 0 && locked == provenance.ConnectionID
}

// Query executes req on the pinned controller while enforcing single-connection
// provenance. It implements [directory.Querier].
func (p *ControllerPin) Query(ctx context.Context, req adldap.SearchRequest) ([]Entry, error) {
	if p == nil || p.client == nil {
		return nil, ErrClosed
	}
	if req.DerefAliases == 0 {
		req.DerefAliases = NeverDerefAliases
	}
	rows, provenance, err := p.client.QueryWithProvenance(ctx, req, SearchOptions{
		SingleNamingContext: req.BaseDN != "",
	})
	if err != nil {
		if p.connectionID.Load() == 0 && provenance.ConnectionID == 0 {
			return nil, fmt.Errorf("%w: %w", ErrPinUnreachable, err)
		}
		return nil, fmt.Errorf("query pinned controller %q: %w", p.endpoint, err)
	}
	if !p.SameEndpoint(provenance) || provenance.ConnectionID == 0 {
		return nil, ErrPinProvenance
	}
	if !p.connectionID.CompareAndSwap(0, uint64(provenance.ConnectionID)) && !p.SameConnection(provenance) {
		return nil, ErrPinProvenance
	}
	return rows, nil
}

// Mutate dispatches req on the locked connection. If the write was sent
// (Outcome != MutationNotSent) and provenance does not match the locked
// ConnectionID, it returns MutationUnknown and [ErrPinProvenance].
func (p *ControllerPin) Mutate(ctx context.Context, req MutationRequest) (MutationResult, error) {
	if p == nil || p.client == nil {
		return MutationResult{Outcome: MutationNotSent}, ErrClosed
	}
	outcome, provenance, err := p.client.Mutate(ctx, req)
	if outcome.Outcome != MutationNotSent && !p.SameConnection(provenance) {
		return MutationResult{Outcome: MutationUnknown}, ErrPinProvenance
	}
	if err != nil {
		return outcome, fmt.Errorf("mutate pinned controller %q: %w", p.endpoint, err)
	}
	return outcome, nil
}

// VerifyRole verifies on the locked connection that the controller's RootDSE
// and NTDS settings match expectedHost and expectRODC.
func (p *ControllerPin) VerifyRole(ctx context.Context, domainBase, expectedHost string, expectRODC bool) error {
	info, err := directory.VerifyControllerRole(ctx, p, domainBase, expectedHost)
	if err != nil {
		if errors.Is(err, ErrPinUnreachable) || errors.Is(err, ErrPinProvenance) {
			return fmt.Errorf("verify pinned controller %q: %w", p.endpoint, err)
		}
		return fmt.Errorf("%w: %w", ErrPinRoleMismatch, err)
	}
	if info.IsRODC != expectRODC {
		return ErrPinRoleMismatch
	}
	return nil
}

// VerifyController runs [ControllerPin.VerifyRole] followed by
// [directory.ReadDomainSID] on the locked connection and returns the canonical
// domain SID string.
func (p *ControllerPin) VerifyController(ctx context.Context, domainBase, expectedHost string, expectRODC bool) (string, error) {
	if err := p.VerifyRole(ctx, domainBase, expectedHost, expectRODC); err != nil {
		return "", err
	}
	sid, err := directory.ReadDomainSID(ctx, p, domainBase)
	if err != nil {
		return "", fmt.Errorf("read pinned controller domain SID: %w", err)
	}
	return sid.String(), nil
}
