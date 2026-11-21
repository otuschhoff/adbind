// Package ldaptransport is the legacy adapter boundary for protected LDAP.
// Public SDK features use the same internal implementation directly.
package ldaptransport

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"

	"github.com/go-ldap/ldap/v3"

	core "github.com/otuschhoff/adbind/ad/internal/ldaptransport"
)

type (
	// Dialer opens the underlying transport connection.
	Dialer = core.Dialer
	// SealedBind authenticates a connection and establishes sealing.
	SealedBind = core.SealedBind
	// SealingClient supplies the negotiated sealing operations.
	SealingClient = core.SealingClient
	// MachineBind authenticates using machine credentials.
	MachineBind = core.MachineBind
	// MachineClient supplies the machine authentication operations.
	MachineClient = core.MachineClient
	// SASLResultError reports a failed LDAP SASL exchange.
	SASLResultError = core.SASLResultError
	// ProtectionError identifies a transport protection failure.
	ProtectionError = core.ProtectionError
	// Policy specifies transport protection and trust requirements.
	Policy = core.Policy
	// Trust holds the configured TLS trust policy.
	Trust = core.Trust
	// Options carries per-operation transport settings.
	Options = core.Options
	// Diagnostic receives trust diagnostics.
	Diagnostic = core.Diagnostic
)

// ProxyFrameLimit is the shared bound on proxy LDAP frames.
const ProxyFrameLimit = core.ProxyFrameLimit

// Shared transport protection and proxy protocol errors.
var (
	ErrProtection            = core.ErrProtection
	ErrUnsupportedProtection = core.ErrUnsupportedProtection
	ErrProxyProtocol         = core.ErrProxyProtocol
)

// Endpoint parses and validates the server endpoint.
func Endpoint(server string) (*url.URL, error) {
	return core.Endpoint(server) //nolint:wrapcheck // Preserve the original endpoint validation error.
}

// Dial opens an LDAP connection under the shared transport policy.
func Dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return core.Dial(ctx, server, trust, dialer, wrap) //nolint:wrapcheck // Preserve the original dial and protection errors.
}

// DialSealed opens an LDAP connection and establishes sealing through bind.
func DialSealed(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind SealedBind) (*ldap.Conn, net.Conn, error) {
	return core.DialSealed(ctx, server, trust, dialer, wrap, bind) //nolint:wrapcheck // Preserve the original dial, bind and protection errors.
}

// DialMachine opens an LDAP connection with the supplied machine bind.
func DialMachine(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind MachineBind) (*ldap.Conn, net.Conn, error) {
	return core.DialMachine(ctx, server, trust, dialer, wrap, bind) //nolint:wrapcheck // Preserve the original machine bind error.
}

// DialProxy opens an LDAP connection using the proxy transport policy.
func DialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return core.DialProxy(ctx, server, trust, dialer, wrap) //nolint:wrapcheck // Preserve the original proxy transport error.
}

// DialAdministrative opens an LDAP connection using the administrative transport policy.
func DialAdministrative(ctx context.Context, server string, trust *tls.Config, dialer Dialer) (*ldap.Conn, net.Conn, error) {
	return core.DialAdministrative(ctx, server, trust, dialer) //nolint:wrapcheck // Preserve the original administrative transport error.
}

// ValidatePolicy checks transport protection and trust settings.
func ValidatePolicy(policy Policy) error {
	return core.ValidatePolicy(policy) //nolint:wrapcheck // Preserve the original policy validation error.
}

// NewTrust builds TLS trust from the supplied policy.
func NewTrust(policy Policy) (*Trust, error) {
	return core.NewTrust(policy) //nolint:wrapcheck // Preserve the original trust initialization error.
}

// NewTrustFromPEM builds TLS trust with the supplied PEM data.
func NewTrustFromPEM(policy Policy, body []byte) (*Trust, error) {
	return core.NewTrustFromPEM(policy, body) //nolint:wrapcheck // Preserve the original trust initialization error.
}

// NewTrustWithDiagnostics builds TLS trust and configures diagnostic reporting.
func NewTrustWithDiagnostics(policy Policy, diagnostic Diagnostic) (*Trust, error) {
	return core.NewTrustWithDiagnostics(policy, diagnostic) //nolint:wrapcheck // Preserve the original trust initialization error.
}

// NewTrustFromPEMWithDiagnostics builds TLS trust with PEM data and diagnostic reporting.
func NewTrustFromPEMWithDiagnostics(policy Policy, body []byte, diagnostic Diagnostic) (*Trust, error) {
	return core.NewTrustFromPEMWithDiagnostics(policy, body, diagnostic) //nolint:wrapcheck // Preserve the original trust initialization error.
}

// WithOptions attaches LDAP transport settings to the context.
func WithOptions(ctx context.Context, options Options) context.Context {
	return core.WithOptions(ctx, options)
}

// ValidateBER checks LDAP BER framing.
func ValidateBER(frame []byte) error {
	return core.ValidateBER(frame) //nolint:wrapcheck // Preserve the original BER validation error.
}

// ProxyFrames applies the proxy LDAP frame bounds to conn.
func ProxyFrames(conn net.Conn) net.Conn { return core.ProxyFrames(conn) }

// AdministrativeFrames applies the administrative LDAP frame bounds to conn.
func AdministrativeFrames(conn net.Conn) net.Conn { return core.AdministrativeFrames(conn) }
