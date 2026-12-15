package ldap

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"

	transport "github.com/otuschhoff/adbind/ad/internal/ldaptransport"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

type (
	// SealedBind configures a GSSAPI-only bind with an exact LDAP service principal.
	SealedBind = transport.SealedBind
	// SealingClient supplies GSSAPI security context and record operations.
	SealingClient = transport.SealingClient
	// MachineBind selects machine authentication over verified TLS or GSS-only sealing.
	MachineBind = transport.MachineBind
	// MachineClient supplies machine authentication and confirms bind completion.
	MachineClient = transport.MachineClient
	// SASLResultError reports an unexpected LDAP result during SASL negotiation.
	SASLResultError = transport.SASLResultError
)

// ProxyFrameLimit is the default maximum byte size of a bounded LDAP frame.
const ProxyFrameLimit = transport.ProxyFrameLimit

// ErrProxyProtocol reports rejection by the bounded LDAP framing layer.
var ErrProxyProtocol = transport.ErrProxyProtocol

// TLSFrames selects the response framing applied after TLS verification.
type TLSFrames uint8

const (
	// TLSUnbounded leaves response decoding to the LDAP connection.
	TLSUnbounded TLSFrames = iota
	// TLSProxy bounds LDAP frames and admits proxy responses.
	TLSProxy
	// TLSAdministrative uses the proxy bounds and additionally admits Add and Modify responses.
	TLSAdministrative
)

// SocketDialer establishes a protected LDAP connection for a caller that owns
// its own session. Unlike Client, it does not manage LDAP operations, reconnect
// or track mutations. The zero value uses the standard TCP dialer and write bounds.
//
// On success the LDAP connection owns the protected layers and their socket.
// The second result is the original socket returned by Dialer, for provenance,
// deadlines, or interrupting I/O; it must not be used to exchange LDAP messages.
// The setup context does not control the session after handoff. On failure both
// results are nil and setup releases the socket and any acquired security context.
type SocketDialer struct {
	Dialer Dialer
	// CheckRemote can reject the physical peer before any protocol I/O or wrapping.
	CheckRemote func(net.Conn) error
	// WrapWrite replaces the default write-deadline wrapper.
	WrapWrite func(net.Conn) net.Conn
	// Wrap adds a layer above the write wrapper, below TLS or SASL.
	// Both wrappers must preserve ownership of the supplied socket.
	Wrap func(net.Conn) net.Conn
}

func (d SocketDialer) setupContext(ctx context.Context) context.Context {
	return transport.WithOptions(ctx, transport.Options{
		CheckRemote: d.CheckRemote,
		WrapWrite:   d.WrapWrite,
	})
}

// ParseEndpoint validates an LDAP or LDAPS URL without opening a socket.
func ParseEndpoint(server string) (*url.URL, error) {
	return transport.Endpoint(server) //nolint:wrapcheck // Preserve exact validation error text for callers wrapping ParseEndpoint.
}

// DialTLS starts an unbound LDAP session after verifying StartTLS or implicit TLS.
func (d SocketDialer) DialTLS(
	ctx context.Context,
	server string,
	trust *tls.Config,
	frames TLSFrames,
) (*ldapwire.Conn, net.Conn, error) {
	ctx = d.setupContext(ctx)
	switch frames {
	case TLSUnbounded:
		return transport.Dial(ctx, server, trust, d.Dialer, d.Wrap) //nolint:wrapcheck // Preserve exact transport error chain for callers wrapping DialTLS.
	case TLSProxy:
		return transport.DialProxy(ctx, server, trust, d.Dialer, d.Wrap) //nolint:wrapcheck // Preserve exact transport error chain for callers wrapping DialTLS.
	case TLSAdministrative:
		return transport.DialAdministrative(ctx, server, trust, d.Dialer, d.Wrap) //nolint:wrapcheck // Preserve exact transport error chain for callers wrapping DialTLS.
	default:
		return nil, nil, fmt.Errorf("%w: invalid LDAP TLS frame mode %d", ErrUnsupportedProtection, frames)
	}
}

// DialSealed consumes bind.Client and starts LDAP only after negotiating GSSAPI
// confidentiality. It does not combine SASL sealing with TLS.
func (d SocketDialer) DialSealed(ctx context.Context, server string, bind SealedBind) (*ldapwire.Conn, net.Conn, error) {
	conn, raw, err := transport.DialSealed(d.setupContext(ctx), server, nil, d.Dialer, d.Wrap, bind)
	if err != nil {
		return nil, nil, fmt.Errorf("dial sealed LDAP: %w", err)
	}
	return conn, raw, nil
}

// DialMachine starts the LDAP reader only after completing the machine bind.
func (d SocketDialer) DialMachine(
	ctx context.Context,
	server string,
	trust *tls.Config,
	bind MachineBind,
) (*ldapwire.Conn, net.Conn, error) {
	conn, raw, err := transport.DialMachine(d.setupContext(ctx), server, trust, d.Dialer, d.Wrap, bind)
	if err != nil {
		return nil, nil, fmt.Errorf("dial machine LDAP: %w", err)
	}
	return conn, raw, nil
}
