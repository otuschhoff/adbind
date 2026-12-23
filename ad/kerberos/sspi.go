package kerberos

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/sspi"
	"github.com/otuschhoff/adbind/ad/observe"
)

type nativeReference struct {
	owner    *Credentials
	once     sync.Once
	cleanup  func() error
	released bool
	context  bool
}

const maxNativeContexts = 64

func (owner *Credentials) reserveNative(isContext bool) (*nativeReference, error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return nil, ErrClosed
	}
	limit := owner.options.MaxClients
	if limit == 0 {
		limit = 16
	}
	if (!isContext && owner.nativeCredentials >= limit) || (isContext && owner.nativeContexts >= maxNativeContexts) {
		return nil, ErrCapacity
	}
	owner.nativeActive++
	if isContext {
		owner.nativeContexts++
	} else {
		owner.nativeCredentials++
	}
	return &nativeReference{owner: owner, context: isContext}, nil
}

func (ref *nativeReference) release(err error) {
	if err != nil {
		ref.owner.mu.Lock()
		if !ref.released {
			if ref.owner.nativeFailed == nil {
				ref.owner.nativeFailed = make(map[*nativeReference]func() error)
			}
			ref.owner.nativeFailed[ref] = ref.cleanup
		}
		ref.owner.mu.Unlock()
		ref.owner.options.Hooks.Completed(context.Background(), "sspi_release", time.Now(), err)
		return
	}
	ref.once.Do(func() {
		owner := ref.owner
		owner.mu.Lock()
		owner.nativeActive--
		if ref.context {
			owner.nativeContexts--
		} else {
			owner.nativeCredentials--
		}
		ref.released = true
		delete(owner.nativeFailed, ref)
		if owner.closed {
			close(owner.changed)
			owner.changed = make(chan struct{})
		}
		owner.mu.Unlock()
		owner.options.Hooks.Completed(context.Background(), "sspi_release", time.Now(), err)
	})
}

func (owner *Credentials) acquireSSPIWithOptions(ctx context.Context, options Options) (_ *Lease, resultErr error) {
	ctx, observed := owner.options.Hooks.StartOSOperation(ctx, "credential_sspi")
	defer func() { observed(resultErr) }()
	ref, err := owner.reserveNative(false)
	if err != nil {
		return nil, err
	}
	value, err := sspi.NewCredential(ctx)
	if value != nil {
		ref.cleanup = value.Close
	}
	if err != nil {
		var cleanupErr error
		if value != nil {
			cleanupErr = value.Close()
		}
		ref.release(cleanupErr)
		return nil, errors.Join(ErrUnavailable, err, cleanupErr)
	}
	principal, principals, err := choosePrincipal(ctx, SourceSSPI, value.Principal(), nil, options)
	username, realm, normalizeErr := normalizeIdentity(principal, options.Realm)
	err = errors.Join(err, normalizeErr)
	if err != nil || username == "" || realm == "" {
		closeErr := value.Close()
		ref.release(closeErr)
		return nil, errors.Join(err, closeErr, errors.New("SSPI current logon identity differs from configured principal or realm"))
	}
	owner.mu.Lock()
	if owner.closed || (owner.identityKnown && (owner.username != username || owner.realm != realm)) {
		owner.mu.Unlock()
		closeErr := value.Close()
		ref.release(closeErr)
		return nil, errors.Join(ErrCredentialsChanged, closeErr)
	}
	owner.username, owner.realm, owner.identityKnown = username, realm, true
	generation := owner.generation
	owner.mu.Unlock()
	return &Lease{owner: owner, native: value, nativeRef: ref, generation: generation, principals: principals}, nil
}

// Identity reports the source and principal of a current, unreleased lease.
func (lease *Lease) Identity() (Identity, error) {
	if lease == nil || (lease.value == nil && lease.native == nil) {
		return Identity{}, errors.New("invalid Kerberos lease")
	}
	if lease.released.Load() || (lease.value != nil && lease.value.Released()) {
		return Identity{}, errors.New("kerberos lease released")
	}
	lease.owner.mu.Lock()
	defer lease.owner.mu.Unlock()
	if lease.owner.closed {
		return Identity{}, ErrClosed
	}
	if lease.owner.generation != lease.generation {
		return Identity{}, ErrCredentialsChanged
	}
	return Identity{Source: lease.owner.source, Principal: lease.owner.username + "@" + lease.owner.realm, Realm: lease.owner.realm}, nil
}

func (owner *Credentials) invalidate() {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.known {
		owner.generation++
		owner.known = false
		owner.cache.Clear()
	}
}

func (lease *Lease) nativeServiceTicket(ctx context.Context, service string) (_ Ticket, resultErr error) {
	ctx, observed := lease.owner.options.Hooks.StartOSOperation(ctx, "service_ticket")
	defer func() { observed(resultErr) }()
	ctx, finish, err := lease.owner.begin(ctx)
	if err != nil {
		return Ticket{}, err
	}
	defer finish()
	identity, err := lease.Identity()
	if err != nil {
		return Ticket{}, err
	}
	request, supplied, hasRealm := strings.Cut(service, "@")
	if hasRealm && !strings.EqualFold(supplied, identity.Realm) {
		return Ticket{}, errors.New("SSPI service realm differs from the credential realm")
	}
	ref, err := lease.owner.reserveNative(true)
	if err != nil {
		return Ticket{}, err
	}
	started := time.Now()
	expiry, cleanup, err := lease.native.ServiceTicket(ctx, request+"@"+identity.Realm)
	var cleanupErr error
	if cleanup != nil {
		ref.cleanup = cleanup
		cleanupErr = cleanup()
	}
	ref.release(cleanupErr)
	err = errors.Join(err, cleanupErr)
	lease.owner.options.Hooks.Completed(ctx, "service_ticket", started, err)
	if err != nil {
		return Ticket{}, err
	}
	metadata := unavailableMetadata(MetadataOSUnavailable)
	metadata.Context = unavailableContext(MetadataNotEstablished)
	metadata.Context.Expires = available(expiry.UTC(), MetadataSSPIContext)
	return Ticket{Service: request, Realm: identity.Realm, metadata: metadata}, nil
}

type nativeContext struct {
	SecurityContext
	ref  *nativeReference
	stop func() bool
}

func (c *nativeContext) TicketMetadata() TicketMetadata {
	if c == nil {
		return unavailableMetadata(MetadataNoContext)
	}
	if provider, ok := c.SecurityContext.(interface{ Metadata() sspi.Metadata }); ok {
		return nativeTicketMetadata(provider.Metadata())
	}
	return unavailableMetadata(MetadataUnsupported)
}

func (c *nativeContext) DeleteSecContext() error {
	err := c.SecurityContext.DeleteSecContext()
	c.stop()
	c.ref.release(err)
	return err //nolint:wrapcheck // Preserve the native cleanup error recorded by the reference.
}

func nativeChannelBindings(request string, state *tls.ConnectionState) ([]byte, bool, error) {
	if state == nil {
		return nil, false, nil
	}
	const hostSPNComponents = 2
	parts := strings.Split(request, "/")
	if len(parts) != hostSPNComponents {
		return nil, false, errors.New("SSPI TLS channel binding requires a host service principal")
	}
	bindings, err := sspi.ChannelBindings(state, parts[1])
	if err != nil {
		return nil, false, err //nolint:wrapcheck // Preserve the channel-binding validation error.
	}
	return bindings, true, nil
}

//nolint:ireturn // Match the opaque public security-context boundary.
func (lease *Lease) nativeSecurityContext(ctx context.Context, service string, state *tls.ConnectionState) (_ SecurityContext, resultErr error) {
	ctx, observed := lease.owner.options.Hooks.StartOSOperation(ctx, "security_context")
	defer func() { observed(resultErr) }()
	if ctx == nil {
		return nil, errors.New("kerberos context is nil")
	}
	identity, err := lease.Identity()
	if err != nil {
		return nil, err
	}
	request, supplied, hasRealm := strings.Cut(service, "@")
	if hasRealm && !strings.EqualFold(supplied, identity.Realm) {
		return nil, errors.New("SSPI service realm differs from the credential realm")
	}
	bindings, _, err := nativeChannelBindings(request, state)
	if err != nil {
		return nil, err
	}
	defer clear(bindings)
	ref, err := lease.owner.reserveNative(true)
	if err != nil {
		return nil, err
	}
	work, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lease.owner.lifecycle, cancel)
	started := time.Now()
	targetSPN := request + "@" + identity.Realm
	value, err := lease.native.NewContext(work, targetSPN, bindings)
	if value != nil {
		ref.cleanup = value.DeleteSecContext
	}
	gssapiHooks := lease.owner.options.Hooks.WithComponent("gssapi")
	gssapiHooks.SecurityContextCompleted(ctx, observe.SecurityContextEvent{
		TargetSPN:         targetSPN,
		TLSChannelBinding: len(bindings) > 0,
	}, started, kerberosObserveError(err))
	if err != nil {
		stop()
		cancel()
		var cleanupErr error
		if value != nil {
			cleanupErr = value.DeleteSecContext()
		}
		ref.release(cleanupErr)
		return nil, errors.Join(err, cleanupErr)
	}
	return &nativeContext{SecurityContext: value, ref: ref, stop: func() bool { cancel(); return stop() }}, nil
}
