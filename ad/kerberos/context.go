package kerberos

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/kerberos/gssapi"
)

// SecurityContext is a scoped, opaque GSSAPI operation. It retains setup
// credentials until deletion, failure or self-contained sealed negotiation.
// The caller must delete it, including after failed negotiation.
//
//nolint:interfacebloat // Preserve the published GSSAPI method set.
type SecurityContext interface {
	InitSecContext(string, []byte) ([]byte, bool, error)
	InitSecContextWithOptions(string, []byte, []int) ([]byte, bool, error)
	NegotiateSaslAuth([]byte, string) ([]byte, error)
	RequireConfidentiality() error
	SealLimits() (int, int, error)
	Wrap([]byte) ([]byte, error)
	Unwrap([]byte) ([]byte, error)
	DeleteSecContext() error
}

// NewSecurityContext creates an application-owned context for the service.
//
//nolint:ireturn,nonamedreturns // Preserve the published opaque return type and declaration.
func (lease *Lease) NewSecurityContext(ctx context.Context, service string) (answer SecurityContext, resultErr error) {
	if lease != nil && lease.native != nil {
		return lease.nativeSecurityContext(ctx, service, nil)
	}

	if lease == nil || lease.value == nil {
		return nil, fmt.Errorf("invalid Kerberos lease")
	}
	ctx, observed := lease.owner.options.Hooks.StartOperation(ctx, "security_context")
	defer func() { observed(resultErr) }()
	ctx, finish, err := lease.owner.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	held, err := lease.value.Retain()
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the credential lease error.
	}
	transfer := false
	defer func() {
		if !transfer {
			held.Release()
		}
	}()
	lease.owner.mu.Lock()
	current := lease.owner.generation == lease.generation && !lease.owner.closed
	lease.owner.mu.Unlock()
	if !current {
		return nil, ErrCredentialsChanged
	}
	started := time.Now()
	ticketCtx, ticketObserved := lease.owner.options.Hooks.StartOperation(ctx, "service_ticket")
	ticket, key, _, details, err := credential.ServiceTicketWithDetails(ticketCtx, held, service)
	ticketObserved(err)
	defer clear(key.KeyValue)
	if errors.Is(err, credential.ErrTicketCapacity) {
		err = errors.Join(ErrCapacity, err)
	}
	lease.owner.options.Hooks.Completed(ctx, "security_context", started, err)
	if err != nil {
		return nil, err
	}
	value := gssapi.NewInitiator(held.Client, ticket, key, held.Release)
	transfer = true
	return &metadataContext{SecurityContext: value, metadata: softwareTicketMetadata(ticket, key, details)}, nil
}

// NewSecurityContextWithTLS supplies verified TLS endpoint channel binding to
// SSPI. File-backed credentials retain the existing software GSSAPI behavior.
//
//nolint:ireturn // Preserve the published opaque return type.
func (lease *Lease) NewSecurityContextWithTLS(ctx context.Context, service string, state *tls.ConnectionState) (SecurityContext, error) {
	if lease != nil && lease.native != nil {
		return lease.nativeSecurityContext(ctx, service, state)
	}
	return lease.NewSecurityContext(ctx, service)
}
