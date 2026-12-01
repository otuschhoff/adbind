// Package ldaptransport adapts application policy to the shared protected LDAP
// transport. Protocol, trust, and framing have one implementation in the SDK.
package ldaptransport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/go-ldap/ldap/v3"

	core "github.com/otuschhoff/adbind/ad/compat/ldaptransport"
	sdkldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

type (
	// Dialer opens the raw socket under the caller's context, before protection
	// is negotiated.
	Dialer = sdkldap.Dialer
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
	ProtectionError = sdkldap.ProtectionError
	// Policy selects LDAP protection, optional CA material, and the
	// certificate revocation mode.
	Policy = sdkldap.TrustPolicy
	// Trust is an immutable TLS trust snapshot. Additional intermediates may
	// help build a chain but do not automatically become trust anchors.
	Trust = sdkldap.Trust
)

// ProxyFrameLimit is the default maximum size in bytes for a bounded LDAP frame.
const ProxyFrameLimit = core.ProxyFrameLimit

var (
	// ErrProtection classifies LDAP connection protection failures.
	ErrProtection = sdkldap.ErrProtection
	// ErrUnsupportedProtection identifies unsupported protection modes.
	ErrUnsupportedProtection = sdkldap.ErrUnsupportedProtection
	// ErrProxyProtocol identifies an invalid frame or operation in bounded LDAP.
	ErrProxyProtocol = core.ErrProxyProtocol
)

// Transport applies a runtime's loop guard to protected LDAP dials. Its zero
// value is suitable for standalone callers.
type Transport struct {
	LoopGuard *netutil.LoopGuard
}

func (t Transport) dialContext(ctx context.Context) context.Context {
	return core.WithOptions(ctx, core.Options{
		DefaultDialer: &net.Dialer{Timeout: 2 * time.Second, Control: t.LoopGuard.Control},
		CheckRemote: func(conn net.Conn) error {
			if remote, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
				return t.LoopGuard.Control("tcp", remote.String(), nil)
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
func Endpoint(server string) (*url.URL, error) {
	endpoint, err := core.Endpoint(server)
	if err != nil {
		return endpoint, fmt.Errorf("parse LDAP endpoint: %w", err)
	}
	return endpoint, nil
}

// Dial opens an unbound LDAP connection only after verifying TLS, using
// StartTLS for ldap URLs and implicit TLS for ldaps URLs.
func Dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return (Transport{}).Dial(ctx, server, trust, dialer, wrap)
}

// Dial opens a TLS-protected LDAP connection with this transport's policy.
func (t Transport) Dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	conn, raw, err := core.Dial(t.dialContext(ctx), server, trust, dialer, wrap)
	if err != nil {
		return conn, raw, fmt.Errorf("open TLS-protected LDAP connection: %w", err)
	}
	return conn, raw, nil
}

// DialSealed completes mutual GSSAPI authentication and confidentiality
// negotiation on an ldap endpoint before starting the LDAP reader. It does
// not combine SASL sealing with TLS.
func DialSealed(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind SealedBind) (*ldap.Conn, net.Conn, error) {
	return (Transport{}).DialSealed(ctx, server, trust, dialer, wrap, bind)
}

// DialSealed opens a GSSAPI-sealed LDAP connection with this transport's policy.
func (t Transport) DialSealed(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind SealedBind) (*ldap.Conn, net.Conn, error) {
	conn, raw, err := core.DialSealed(t.dialContext(ctx), server, trust, dialer, wrap, bind)
	if err != nil {
		return conn, raw, fmt.Errorf("open GSSAPI-sealed LDAP connection: %w", err)
	}
	return conn, raw, nil
}

// DialMachine completes a machine bind before starting the LDAP reader. The
// bind must explicitly select native SASL over verified TLS or GSS-only sealing.
func DialMachine(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind MachineBind) (*ldap.Conn, net.Conn, error) {
	conn, raw, err := core.DialMachine((Transport{}).dialContext(ctx), server, trust, dialer, wrap, bind)
	if err != nil {
		return conn, raw, fmt.Errorf("open authenticated machine LDAP connection: %w", err)
	}
	return conn, raw, nil
}

// DialProxy opens an unbound LDAP connection over verified TLS and checks
// incoming frames against the proxy protocol and size limits.
func DialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return (Transport{}).DialProxy(ctx, server, trust, dialer, wrap)
}

// DialProxy opens a bounded LDAP proxy connection with this transport's policy.
func (t Transport) DialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	conn, raw, err := core.DialProxy(t.dialContext(ctx), server, trust, dialer, wrap)
	if err != nil {
		return conn, raw, fmt.Errorf("open LDAP proxy connection: %w", err)
	}
	return conn, raw, nil
}

// DialAdministrative opens an unbound LDAP connection over verified TLS with
// bounded framing that also admits Add and Modify responses for provisioning.
func DialAdministrative(ctx context.Context, server string, trust *tls.Config, dialer Dialer) (*ldap.Conn, net.Conn, error) {
	return (Transport{}).DialAdministrative(ctx, server, trust, dialer)
}

// DialAdministrative opens a bounded provisioning connection with this transport's policy.
func (t Transport) DialAdministrative(ctx context.Context, server string, trust *tls.Config, dialer Dialer) (*ldap.Conn, net.Conn, error) {
	conn, raw, err := core.DialAdministrative(t.dialContext(ctx), server, trust, dialer)
	if err != nil {
		return conn, raw, fmt.Errorf("open administrative LDAP connection: %w", err)
	}
	return conn, raw, nil
}

// ValidatePolicy rejects unsupported protection or revocation modes. It does
// not load certificate material or open a connection.
func ValidatePolicy(policy Policy) error {
	if err := sdkldap.ValidateTrustPolicy(policy); err != nil {
		return fmt.Errorf("validate LDAP transport policy: %w", err)
	}
	return nil
}

// NewTrust snapshots host trust and loads the optional CA file specified by
// policy. It logs host trust warnings and returns configuration or load errors.
func NewTrust(appLogger *logging.Logger, policy Policy) (*Trust, error) {
	return NewTrustWithDiagnostics(policy, appLogger.Warnf)
}

// NewTrustWithDiagnostics snapshots trust using a caller-owned warning callback.
func NewTrustWithDiagnostics(policy Policy, warnf func(string, ...any)) (*Trust, error) {
	trust, err := sdkldap.NewTrustWithDiagnostics(policy, warnf)
	if err != nil {
		return trust, fmt.Errorf("load LDAP trust: %w", err)
	}
	return trust, nil
}

// NewTrustFromPEM snapshots host trust and uses the supplied CA bytes instead
// of opening the policy's CA file. The bytes contribute to the trust fingerprint.
func NewTrustFromPEM(appLogger *logging.Logger, policy Policy, body []byte) (*Trust, error) {
	trust, err := sdkldap.NewTrustFromPEMWithDiagnostics(policy, body, appLogger.Warnf)
	if err != nil {
		return trust, fmt.Errorf("load LDAP trust from PEM: %w", err)
	}
	return trust, nil
}

// ValidateBER checks size and structure before decoding a complete BER
// snapshot, which may contain concatenated LDAP messages.
func ValidateBER(frame []byte) error {
	if err := core.ValidateBER(frame); err != nil {
		return fmt.Errorf("validate LDAP BER snapshot: %w", err)
	}
	return nil
}

// ProxyFrames checks incoming LDAP frames for protocol and size violations
// before handing their bytes to the LDAP decoder.
func ProxyFrames(conn net.Conn) net.Conn { return core.ProxyFrames(conn) }

// AdministrativeFrames applies the proxy's BER bounds while also allowing
// Add and Modify result messages used for host provisioning.
func AdministrativeFrames(conn net.Conn) net.Conn { return core.AdministrativeFrames(conn) }
