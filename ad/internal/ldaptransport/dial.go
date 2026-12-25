package ldaptransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	transportconn "github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

const (
	schemeLDAP          = "ldap"
	schemeLDAPS         = "ldaps"
	protectionTLS       = "tls"
	protectionGSSSeal   = "gss_seal"
	defaultLDAPPortStr  = "389"
	defaultLDAPSPortStr = "636"
	defaultDialTimeout  = 2 * time.Second
)

//nolint:gochecknoglobals // Shared default dialer avoids allocating a net.Dialer per LDAP dial.
var defaultNetDialer = net.Dialer{Timeout: defaultDialTimeout}

// Dialer opens a socket to the selected LDAP endpoint.
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Endpoint validates an LDAP or LDAPS endpoint without opening a connection.
func Endpoint(server string) (*url.URL, error) {
	endpoint, err := url.Parse(server)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || (endpoint.Path != "" && endpoint.Path != "/") || (endpoint.Scheme != schemeLDAP && endpoint.Scheme != schemeLDAPS) {
		return nil, errors.New("LDAP endpoint must be an ldap/ldaps URL with only host and port")
	}
	if port := endpoint.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > math.MaxUint16 {
			return nil, errors.New("LDAP endpoint port must be 1-65535")
		}
	}
	return endpoint, nil
}

// Dial exposes no LDAP connection until StartTLS/LDAPS verification completes.
func Dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return dialBounded(ctx, server, trust, dialer, wrap, dialConfig{})
}

// SealedBind configures a GSS-only LDAP bind.
type SealedBind struct {
	Client SealingClient
	SPN    string
	TLS    bool
	Proxy  bool
}

// DialSealed completes mutual authentication and confidentiality negotiation
// before the LDAP reader can consume any protected records.
func DialSealed(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind SealedBind) (*ldap.Conn, net.Conn, error) {
	if bind.Client == nil || bind.SPN == "" {
		if bind.Client != nil {
			_ = bind.Client.DeleteSecContext()
		}
		return nil, nil, &ProtectionError{Err: errors.New("sealed LDAP requires a GSSAPI context and exact SPN")}
	}
	if bind.TLS {
		_ = bind.Client.DeleteSecContext()
		return nil, nil, fmt.Errorf("%w: Active Directory does not permit SASL sign/seal over TLS", ErrUnsupportedProtection)
	}
	return dialBounded(ctx, server, trust, dialer, wrap, dialConfig{bind: &bind, proxy: bind.Proxy})
}

type dialConfig struct {
	bind           *SealedBind
	machine        *MachineBind
	proxy          bool
	administrative bool
	external       bool
}

// DialProxy opens a verified TLS session with bounded LDAP framing.
func DialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return dialBounded(ctx, server, trust, dialer, wrap, dialConfig{proxy: true})
}

// DialExternal opens a verified direct LDAPS session with client-certificate
// authentication and completes a SASL EXTERNAL bind before admitting LDAP
// operations.
func DialExternal(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return dialBounded(ctx, server, trust, dialer, wrap, dialConfig{proxy: true, external: true})
}

// DialAdministrative opens a verified TLS session restricted to administrative LDAP frames.
func DialAdministrative(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return dialBounded(ctx, server, trust, dialer, wrap, dialConfig{proxy: true, administrative: true})
}

func validateDialTrust(host string, trust *tls.Config) error {
	if trust == nil || trust.InsecureSkipVerify || trust.ServerName == "" || trust.MinVersion < tls.VersionTLS12 {
		return errors.New("LDAP requires verified TLS 1.2+ before application operations")
	}
	if net.ParseIP(host) == nil && !strings.EqualFold(strings.TrimSuffix(trust.ServerName, "."), strings.TrimSuffix(host, ".")) {
		return &ProtectionError{Host: host, Err: errors.New("TLS server name must identify the LDAP endpoint")}
	}
	return nil
}

func dialBounded(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, cfg dialConfig) (*ldap.Conn, net.Conn, error) {
	transferred := false
	if cfg.bind != nil {
		defer func() {
			if !transferred {
				_ = cfg.bind.Client.DeleteSecContext()
			}
		}()
	}
	if ctx == nil {
		return nil, nil, errors.New("LDAP dial requires context")
	}
	endpoint, err := Endpoint(server)
	if err != nil {
		return nil, nil, err
	}
	verifiedTLS, _, err := dialProtection(endpoint, trust, cfg)
	if err != nil {
		return nil, nil, err
	}
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, nil, cancelErr //nolint:wrapcheck // Preserve the caller's context sentinel.
	}
	options, _ := ctx.Value(optionsKey{}).(Options)
	address := EndpointAddress(endpoint)
	raw, err := openSocket(ctx, address, dialer, options)
	if err != nil {
		return nil, nil, err
	}
	if err = prepareSocket(ctx, raw, options); err != nil {
		return nil, nil, errors.Join(err, raw.Close())
	}
	stop := transportconn.CloseOnCancel(ctx, raw)
	defer stop()
	if options.Mutation != nil {
		raw = &mutationPhysicalConn{Conn: raw, tracker: options.Mutation}
	}
	wrapped, err := wrapSocket(raw, wrap, options)
	if err != nil {
		return nil, nil, errors.Join(err, raw.Close())
	}
	layers := dialLayers{
		conn: wrapped, hooks: options.Hooks, address: address, host: endpoint.Hostname(),
	}
	if err = layers.protect(ctx, endpoint.Scheme, verifiedTLS, cfg); err != nil {
		return nil, nil, errors.Join(err, layers.conn.Close())
	}
	conn := startLDAP(layers.conn, verifiedTLS != nil, cfg.proxy || options.ProxyFrames, cfg.administrative, options)
	stop()
	if err = finishDial(ctx, conn, raw); err != nil {
		return nil, nil, err
	}
	transferred = true
	return conn, raw, nil
}

func dialProtection(endpoint *url.URL, trust *tls.Config, cfg dialConfig) (*tls.Config, bool, error) {
	host := endpoint.Hostname()
	if err := validateBindSPNs(host, cfg.bind, cfg.machine); err != nil {
		return nil, false, err
	}
	if cfg.external {
		return dialExternalProtection(endpoint, host, trust)
	}
	useTLS := cfg.bind == nil && (cfg.machine == nil || cfg.machine.Protection == protectionTLS)
	if !useTLS {
		if endpoint.Scheme != schemeLDAP {
			return nil, false, &ProtectionError{Host: host, Err: errors.New("GSS-only LDAP requires ldap://; select tls for ldaps://")}
		}
		return nil, false, nil
	}
	if err := validateDialTrust(host, trust); err != nil {
		return nil, false, err
	}
	return trust, true, nil
}

func validateBindSPNs(host string, bind *SealedBind, machine *MachineBind) error {
	if bind != nil {
		if err := validateLDAPSPN(bind.SPN, host, "sealed"); err != nil {
			return err
		}
	}
	if machine != nil {
		return validateLDAPSPN(machine.SPN, host, "machine")
	}
	return nil
}

func validateLDAPSPN(spn, host, kind string) error {
	index := strings.LastIndexByte(spn, '@')
	if index <= 0 || index == len(spn)-1 || !strings.EqualFold(spn[:index], "ldap/"+strings.TrimSuffix(host, ".")) {
		return &ProtectionError{Host: host, Err: fmt.Errorf("%s LDAP SPN must identify the connected DC and target realm", kind)}
	}
	return nil
}

func dialExternalProtection(endpoint *url.URL, host string, trust *tls.Config) (*tls.Config, bool, error) {
	if endpoint.Scheme != schemeLDAPS {
		return nil, false, &ProtectionError{Host: host, Err: errors.New("SASL EXTERNAL bind requires ldaps://")}
	}
	if err := validateDialTrust(host, trust); err != nil {
		return nil, false, err
	}
	if trust == nil || (len(trust.Certificates) == 0 && trust.GetClientCertificate == nil) {
		return nil, false, &ProtectionError{Host: host, Err: errors.New("SASL EXTERNAL bind requires a client certificate")}
	}
	return trust, true, nil
}

// EndpointAddress returns the socket address for a validated LDAP URL.
func EndpointAddress(endpoint *url.URL) string {
	port := endpoint.Port()
	if port == "" {
		port = defaultLDAPPortStr
		if endpoint.Scheme == schemeLDAPS {
			port = defaultLDAPSPortStr
		}
	}
	return net.JoinHostPort(endpoint.Hostname(), port)
}

func openSocket(ctx context.Context, address string, dialer Dialer, options Options) (net.Conn, error) {
	if dialer == nil {
		dialer = options.DefaultDialer
	}
	if dialer == nil {
		dialer = &defaultNetDialer
	}
	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()
	raw, err := dialObserved(dialCtx, address, dialer, options.Hooks)
	if err != nil {
		return nil, fmt.Errorf("LDAP transport connect: %w", err)
	}
	if raw == nil {
		return nil, errors.New("LDAP transport dialer returned nil connection")
	}
	return raw, nil
}

func dialObserved(ctx context.Context, address string, dialer Dialer, hooks observe.Hooks) (net.Conn, error) {
	if observed, ok := dialer.(interface {
		DialObserved(context.Context, string, string, observe.Hooks) (net.Conn, error)
	}); ok {
		return observed.DialObserved(ctx, "tcp", address, hooks) //nolint:wrapcheck // The caller classifies all socket dial errors.
	}
	work, finish := hooks.StartAttempt(ctx, observe.ConnectionTrace,
		observe.ExchangeEvent{Protocol: schemeLDAP, Request: "connect", Server: address, Transport: "tcp"})
	raw, err := dialer.DialContext(work, "tcp", address)
	peer := ""
	if raw != nil && raw.RemoteAddr() != nil {
		peer = raw.RemoteAddr().String()
	}
	finish(peer, false, err)
	return raw, err //nolint:wrapcheck // The caller classifies all socket dial errors.
}

func prepareSocket(ctx context.Context, raw net.Conn, options Options) error {
	if options.CheckRemote != nil {
		if err := options.CheckRemote(raw); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(defaultDialTimeout)
	if total, ok := ctx.Deadline(); ok {
		if options.OperationTimeout > 0 || total.Before(deadline) {
			deadline = total
		}
	}
	return raw.SetDeadline(deadline) //nolint:wrapcheck // The caller joins this error with any cleanup failure.
}

func wrapSocket(raw net.Conn, wrap func(net.Conn) net.Conn, options Options) (net.Conn, error) {
	var bounded net.Conn
	if options.WrapWrite != nil {
		bounded = options.WrapWrite(raw)
		if bounded == nil {
			return nil, errors.New("LDAP write wrapper returned nil connection")
		}
	} else {
		bounded = &writeDeadlineConn{Conn: raw, timeout: options.OperationTimeout}
	}
	if wrap != nil {
		bounded = wrap(bounded)
		if bounded == nil {
			return nil, errors.New("LDAP socket wrapper returned nil connection")
		}
	}
	return bounded, nil
}

type dialLayers struct {
	conn          net.Conn
	hooks         observe.Hooks
	address, host string
}

func (layers *dialLayers) protect(ctx context.Context, scheme string, trust *tls.Config, cfg dialConfig) error {
	var tlsState *tls.ConnectionState
	if trust != nil {
		state, err := layers.secureTLS(ctx, scheme, trust)
		if err != nil {
			return err
		}
		tlsState = &state
	}
	if cfg.external {
		bindCtx, finish := layers.hooks.StartOperation(ctx, "ldap_bind")
		err := negotiateExternalBind(handshakeObservation(bindCtx, layers.conn, layers.hooks, layers.address))
		finish(ObserveError(err))
		if err != nil {
			return handshakeFailure(ctx, layers.host, err)
		}
		return nil
	}
	if cfg.machine != nil {
		if err := layers.bindMachine(ctx, cfg.machine, tlsState); err != nil {
			return err
		}
	}
	if cfg.bind != nil {
		bindCtx, finish := layers.hooks.StartOperation(ctx, "ldap_bind")
		sealed, err := negotiateSealedBind(handshakeObservation(bindCtx, layers.conn, layers.hooks, layers.address), cfg.bind.Client, cfg.bind.SPN)
		finish(ObserveError(err))
		if err != nil {
			return handshakeFailure(ctx, layers.host, err)
		}
		layers.conn = sealed
	}
	return nil
}

func (layers *dialLayers) secureTLS(ctx context.Context, scheme string, trust *tls.Config) (tls.ConnectionState, error) {
	if scheme == schemeLDAP {
		startCtx, finish := layers.hooks.StartOperation(ctx, "ldap_start_tls")
		err := negotiateStartTLS(handshakeObservation(startCtx, layers.conn, layers.hooks, layers.address))
		finish(ObserveError(err))
		if err != nil {
			return tls.ConnectionState{}, handshakeFailure(ctx, trust.ServerName, err)
		}
	}
	secure := tls.Client(layers.conn, trust.Clone())
	layers.conn = secure
	work, finish := layers.hooks.StartOperation(ctx, "ldap_tls")
	err := secure.HandshakeContext(work)
	finish(ObserveError(err))
	if err != nil {
		return tls.ConnectionState{}, handshakeFailure(ctx, trust.ServerName, err)
	}
	return secure.ConnectionState(), nil
}

func (layers *dialLayers) bindMachine(ctx context.Context, machine *MachineBind, tlsState *tls.ConnectionState) error {
	bindCtx, finish := layers.hooks.StartOperation(ctx, "ldap_bind")
	client, err := machine.NewContext(bindCtx, tlsState)
	if err != nil || client == nil {
		if client != nil {
			err = errors.Join(err, client.DeleteSecContext())
		}
		if err == nil {
			err = errors.New("machine LDAP factory returned no security context")
		}
		finish(ObserveError(err))
		return err
	}
	protected, err := negotiateMachineBind(handshakeObservation(bindCtx, layers.conn, layers.hooks, layers.address), client, machine.SPN, machine.Protection)
	finish(ObserveError(err))
	if err != nil {
		return handshakeFailure(ctx, layers.host, err)
	}
	layers.conn = protected
	return nil
}

func handshakeFailure(ctx context.Context, host string, err error) error {
	if cancelErr := ctx.Err(); cancelErr != nil {
		return cancelErr //nolint:wrapcheck // A canceled handshake preserves the caller's context sentinel.
	}
	return protectionFailure(host, err)
}

func startLDAP(bounded net.Conn, useTLS, proxy, administrative bool, options Options) *ldap.Conn {
	if proxy {
		if administrative {
			bounded = AdministrativeFrames(bounded)
		} else {
			bounded = profileFrames(bounded, options.MaxFrameBytes, options.MaxBERNodes, options.FrameError, options.Mutation)
		}
	}
	conn := ldap.NewConn(bounded, useTLS)
	conn.Start()
	timeout := options.OperationTimeout
	if timeout == 0 {
		timeout = defaultDialTimeout
	}
	conn.SetTimeout(timeout)
	return conn
}

func finishDial(ctx context.Context, conn *ldap.Conn, raw net.Conn) error {
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return err //nolint:wrapcheck // Preserve cancellation before publishing the session.
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return err //nolint:wrapcheck // Preserve the original socket deadline error.
	}
	return nil
}

func protectionFailure(host string, err error) error {
	var cert *tls.CertificateVerificationError
	var hostname x509.HostnameError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	if errors.Is(err, ErrProtection) || errors.As(err, &cert) || errors.As(err, &hostname) || errors.As(err, &authority) || errors.As(err, &invalid) {
		return &ProtectionError{Host: host, Err: err}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrShortWrite) || errors.Is(err, net.ErrClosed) {
		return err
	}
	if _, ok := errors.AsType[net.Error](err); ok {
		return fmt.Errorf("LDAP TLS transport: %w", err)
	}
	return &ProtectionError{Host: host, Err: err}
}
