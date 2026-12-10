package kerberos

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/kerberos/gssapi"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
)

// APOptionMutualRequired is the Kerberos AP-REQ option bit requesting mutual
// authentication (RFC 4120 §5.5.1), for use with
// [SecurityContext.InitSecContextWithOptions] or [InitMutualSecContext].
const APOptionMutualRequired = flags.APOptionMutualRequired

// InitMutualSecContext advances a GSSAPI handshake on sc with mutual
// authentication requested ([APOptionMutualRequired]), without requiring
// callers to import gokrb5 flag packages.
func InitMutualSecContext(sc SecurityContext, target string, input []byte) ([]byte, bool, error) {
	if sc == nil {
		return nil, false, errors.New("invalid Kerberos security context")
	}
	return sc.InitSecContextWithOptions(target, input, []int{APOptionMutualRequired}) //nolint:wrapcheck // Preserve the SecurityContext error.
}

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
//nolint:ireturn // Preserve the published opaque return type and declaration.
func (lease *Lease) NewSecurityContext(ctx context.Context, service string) (SecurityContext, error) {
	return lease.newSecurityContext(ctx, service, nil)
}

// NewSecurityContextWithTLS supplies verified TLS endpoint channel binding to
// SSPI. File-backed credentials retain the existing software GSSAPI behavior.
//
//nolint:ireturn // Preserve the published opaque return type.
func (lease *Lease) NewSecurityContextWithTLS(ctx context.Context, service string, state *tls.ConnectionState) (SecurityContext, error) {
	return lease.newSecurityContext(ctx, service, state)
}

//nolint:ireturn,nonamedreturns // Preserve the published opaque return type and deferred observation.
func (lease *Lease) newSecurityContext(ctx context.Context, service string, state *tls.ConnectionState) (answer SecurityContext, resultErr error) {
	if lease != nil && lease.native != nil {
		return lease.nativeSecurityContext(ctx, service, state)
	}

	if lease == nil || lease.value == nil {
		return nil, errors.New("invalid Kerberos lease")
	}
	gssapiHooks := lease.owner.options.Hooks.WithComponent("gssapi")
	ctx, observed := gssapiHooks.StartOperation(ctx, "security_context")
	defer func() { observed(kerberosObserveError(resultErr)) }()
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
	ticket, key, cached, details, err := lease.softwareServiceTicket(ticketCtx, held, service)
	ticketObserved(kerberosObserveError(err))
	defer clear(key.KeyValue)
	if errors.Is(err, credential.ErrTicketCapacity) {
		err = errors.Join(ErrCapacity, err)
	}
	var metadata TicketMetadata
	if err == nil {
		metadata = softwareTicketMetadata(ticket, key, details)
	}
	recordSoftwareSecurityContext(ctx, gssapiHooks, service, state != nil, cached, started, key.KeyType, metadata, err)
	if err != nil {
		return nil, err
	}
	value := gssapi.NewInitiator(held.Client, ticket, key, held.Release)
	transfer = true
	return &metadataContext{SecurityContext: value, metadata: metadata}, nil
}

func recordSoftwareSecurityContext(
	ctx context.Context,
	hooks observe.Hooks,
	service string,
	tlsChannelBinding, cached bool,
	started time.Time,
	enctypeID int32,
	metadata TicketMetadata,
	err error,
) {
	scEvent := observe.SecurityContextEvent{
		TargetSPN:         strings.TrimSpace(service),
		TLSChannelBinding: tlsChannelBinding,
		CacheHit:          cached,
	}
	if err == nil {
		scEvent.EnctypeID = enctypeID
		if metadata.SessionKey.Name.Available {
			scEvent.Enctype = metadata.SessionKey.Name.Value
		}
	}
	hooks.SecurityContextCompleted(ctx, scEvent, started, kerberosObserveError(err))
}
