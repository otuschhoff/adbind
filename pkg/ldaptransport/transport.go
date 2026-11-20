// Package ldaptransport adapts application policy to the shared protected LDAP
// transport. Protocol, trust, and framing have one implementation in the SDK.
package ldaptransport

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"time"

	"github.com/go-ldap/ldap/v3"

	core "github.com/otuschhoff/adbind/ad/compat/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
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
)

const ProxyFrameLimit = core.ProxyFrameLimit

var (
	ErrProtection            = core.ErrProtection
	ErrUnsupportedProtection = core.ErrUnsupportedProtection
	ErrProxyProtocol         = core.ErrProxyProtocol
)

func legacyContext(ctx context.Context) context.Context {
	return core.WithOptions(ctx, core.Options{
		DefaultDialer: &net.Dialer{Timeout: 2 * time.Second, Control: netutil.GuardLocalProxyDial},
		CheckRemote: func(conn net.Conn) error {
			if remote, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
				return netutil.GuardLocalProxyDial("tcp", remote.String(), nil)
			}
			return nil
		},
		WrapWrite: func(conn net.Conn) net.Conn {
			return &netutil.WriteDeadlineConn{Conn: conn, Timeout: 2 * time.Second}
		},
	})
}

func Endpoint(server string) (*url.URL, error) { return core.Endpoint(server) }

func Dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return core.Dial(legacyContext(ctx), server, trust, dialer, wrap)
}

func DialSealed(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind SealedBind) (*ldap.Conn, net.Conn, error) {
	return core.DialSealed(legacyContext(ctx), server, trust, dialer, wrap, bind)
}

func DialMachine(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind MachineBind) (*ldap.Conn, net.Conn, error) {
	return core.DialMachine(legacyContext(ctx), server, trust, dialer, wrap, bind)
}

func DialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return core.DialProxy(legacyContext(ctx), server, trust, dialer, wrap)
}

func DialAdministrative(ctx context.Context, server string, trust *tls.Config, dialer Dialer) (*ldap.Conn, net.Conn, error) {
	return core.DialAdministrative(legacyContext(ctx), server, trust, dialer)
}

func ValidatePolicy(policy Policy) error { return core.ValidatePolicy(policy) }

func NewTrust(policy Policy) (*Trust, error) {
	return core.NewTrustWithDiagnostics(policy, logging.Warnf)
}

func NewTrustFromPEM(policy Policy, body []byte) (*Trust, error) {
	return core.NewTrustFromPEMWithDiagnostics(policy, body, logging.Warnf)
}

func ValidateBER(frame []byte) error              { return core.ValidateBER(frame) }
func ProxyFrames(conn net.Conn) net.Conn          { return core.ProxyFrames(conn) }
func AdministrativeFrames(conn net.Conn) net.Conn { return core.AdministrativeFrames(conn) }
