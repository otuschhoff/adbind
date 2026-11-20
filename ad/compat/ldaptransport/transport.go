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
	Dialer          = core.Dialer
	SealedBind      = core.SealedBind
	SealingClient   = core.SealingClient
	MachineBind     = core.MachineBind
	MachineClient   = core.MachineClient
	SASLResultError = core.SASLResultError
	ProtectionError = core.ProtectionError
	Policy          = core.Policy
	Trust           = core.Trust
	Options         = core.Options
	Diagnostic      = core.Diagnostic
)

const ProxyFrameLimit = core.ProxyFrameLimit

var (
	ErrProtection            = core.ErrProtection
	ErrUnsupportedProtection = core.ErrUnsupportedProtection
	ErrProxyProtocol         = core.ErrProxyProtocol
)

func Endpoint(server string) (*url.URL, error) { return core.Endpoint(server) }

func Dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return core.Dial(ctx, server, trust, dialer, wrap)
}

func DialSealed(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind SealedBind) (*ldap.Conn, net.Conn, error) {
	return core.DialSealed(ctx, server, trust, dialer, wrap, bind)
}

func DialMachine(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind MachineBind) (*ldap.Conn, net.Conn, error) {
	return core.DialMachine(ctx, server, trust, dialer, wrap, bind)
}

func DialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return core.DialProxy(ctx, server, trust, dialer, wrap)
}

func DialAdministrative(ctx context.Context, server string, trust *tls.Config, dialer Dialer) (*ldap.Conn, net.Conn, error) {
	return core.DialAdministrative(ctx, server, trust, dialer)
}

func ValidatePolicy(policy Policy) error     { return core.ValidatePolicy(policy) }
func NewTrust(policy Policy) (*Trust, error) { return core.NewTrust(policy) }
func NewTrustFromPEM(policy Policy, body []byte) (*Trust, error) {
	return core.NewTrustFromPEM(policy, body)
}

func NewTrustWithDiagnostics(policy Policy, diagnostic Diagnostic) (*Trust, error) {
	return core.NewTrustWithDiagnostics(policy, diagnostic)
}

func NewTrustFromPEMWithDiagnostics(policy Policy, body []byte, diagnostic Diagnostic) (*Trust, error) {
	return core.NewTrustFromPEMWithDiagnostics(policy, body, diagnostic)
}

func WithOptions(ctx context.Context, options Options) context.Context {
	return core.WithOptions(ctx, options)
}
func ValidateBER(frame []byte) error              { return core.ValidateBER(frame) }
func ProxyFrames(conn net.Conn) net.Conn          { return core.ProxyFrames(conn) }
func AdministrativeFrames(conn net.Conn) net.Conn { return core.AdministrativeFrames(conn) }
