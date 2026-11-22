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
	// Dialer opens the raw socket under the caller's context, before protection
	// is negotiated.
	Dialer = core.Dialer
	// SealedBind specifies the GSSAPI context and exact service principal for
	// a sealed connection, optionally with proxy frame bounds.
	SealedBind = core.SealedBind
	// SealingClient negotiates the GSSAPI security layer and wraps and unwraps
	// LDAP records within the negotiated limits.
	SealingClient = core.SealingClient
	// MachineBind selects protection, the exact service principal, and the
	// context factory for a machine bind.
	MachineBind = core.MachineBind
	// MachineClient owns a machine SASL security context and confirms bind
	// completion before the LDAP session is handed to the caller.
	MachineClient = core.MachineClient
	// SASLResultError reports a bind negotiation response with an unexpected
	// LDAP result code.
	SASLResultError = core.SASLResultError
	// ProtectionError identifies a protection failure and retains its LDAP
	// host and underlying error.
	ProtectionError = core.ProtectionError
	// Policy selects LDAP protection, optional CA material, and the
	// certificate revocation mode.
	Policy = core.Policy
	// Trust is an immutable TLS trust snapshot. Additional intermediates may
	// help build a chain but do not automatically become trust anchors.
	Trust = core.Trust
)

// ProxyFrameLimit is the default maximum size in bytes for a bounded LDAP frame.
const ProxyFrameLimit = core.ProxyFrameLimit

var (
	// ErrProtection classifies LDAP connection protection failures.
	ErrProtection = core.ErrProtection
	// ErrUnsupportedProtection identifies unsupported protection modes.
	ErrUnsupportedProtection = core.ErrUnsupportedProtection
	// ErrProxyProtocol identifies an invalid frame or operation in bounded LDAP.
	ErrProxyProtocol = core.ErrProxyProtocol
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

// Endpoint parses an LDAP or LDAPS URL with a required host and optional
// port. It rejects credentials, query, fragment, and non-root paths without
// opening a connection.
func Endpoint(server string) (*url.URL, error) { return core.Endpoint(server) }

// Dial opens an unbound LDAP connection only after verifying TLS, using
// StartTLS for ldap URLs and implicit TLS for ldaps URLs.
func Dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return core.Dial(legacyContext(ctx), server, trust, dialer, wrap)
}

// DialSealed completes mutual GSSAPI authentication and confidentiality
// negotiation on an ldap endpoint before starting the LDAP reader. It does
// not combine SASL sealing with TLS.
func DialSealed(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind SealedBind) (*ldap.Conn, net.Conn, error) {
	return core.DialSealed(legacyContext(ctx), server, trust, dialer, wrap, bind)
}

// DialMachine completes a machine bind before starting the LDAP reader. The
// bind must explicitly select native SASL over verified TLS or GSS-only sealing.
func DialMachine(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind MachineBind) (*ldap.Conn, net.Conn, error) {
	return core.DialMachine(legacyContext(ctx), server, trust, dialer, wrap, bind)
}

// DialProxy opens an unbound LDAP connection over verified TLS and checks
// incoming frames against the proxy protocol and size limits.
func DialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return core.DialProxy(legacyContext(ctx), server, trust, dialer, wrap)
}

// DialAdministrative opens an unbound LDAP connection over verified TLS with
// bounded framing that also admits Add and Modify responses for provisioning.
func DialAdministrative(ctx context.Context, server string, trust *tls.Config, dialer Dialer) (*ldap.Conn, net.Conn, error) {
	return core.DialAdministrative(legacyContext(ctx), server, trust, dialer)
}

// ValidatePolicy rejects unsupported protection or revocation modes. It does
// not load certificate material or open a connection.
func ValidatePolicy(policy Policy) error { return core.ValidatePolicy(policy) }

// NewTrust snapshots host trust and loads the optional CA file specified by
// policy. It logs host trust warnings and returns configuration or load errors.
func NewTrust(policy Policy) (*Trust, error) {
	return core.NewTrustWithDiagnostics(policy, logging.Warnf)
}

// NewTrustFromPEM snapshots host trust and uses the supplied CA bytes instead
// of opening the policy's CA file. The bytes contribute to the trust fingerprint.
func NewTrustFromPEM(policy Policy, body []byte) (*Trust, error) {
	return core.NewTrustFromPEMWithDiagnostics(policy, body, logging.Warnf)
}

// ValidateBER checks size and structure before decoding a complete BER
// snapshot, which may contain concatenated LDAP messages.
func ValidateBER(frame []byte) error { return core.ValidateBER(frame) }

// ProxyFrames checks incoming LDAP frames for protocol and size violations
// before handing their bytes to the LDAP decoder.
func ProxyFrames(conn net.Conn) net.Conn { return core.ProxyFrames(conn) }

// AdministrativeFrames applies the proxy's BER bounds while also allowing
// Add and Modify result messages used for host provisioning.
func AdministrativeFrames(conn net.Conn) net.Conn { return core.AdministrativeFrames(conn) }
