package ldaptransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	transportconn "github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/observe"
)

type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func Endpoint(server string) (*url.URL, error) {
	endpoint, err := url.Parse(server)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || (endpoint.Path != "" && endpoint.Path != "/") || (endpoint.Scheme != "ldap" && endpoint.Scheme != "ldaps") {
		return nil, errors.New("LDAP endpoint must be an ldap/ldaps URL with only host and port")
	}
	if port := endpoint.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return nil, errors.New("LDAP endpoint port must be 1-65535")
		}
	}
	return endpoint, nil
}

// Dial exposes no LDAP connection until StartTLS/LDAPS verification completes.
func Dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return dial(ctx, server, trust, dialer, wrap, nil)
}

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
	return dial(ctx, server, trust, dialer, wrap, &bind)
}

func dial(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind *SealedBind) (*ldap.Conn, net.Conn, error) {
	return dialProxy(ctx, server, trust, dialer, wrap, bind, bind != nil && bind.Proxy, nil)
}

func DialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn) (*ldap.Conn, net.Conn, error) {
	return dialProxy(ctx, server, trust, dialer, wrap, nil, true, nil)
}

func DialAdministrative(ctx context.Context, server string, trust *tls.Config, dialer Dialer) (*ldap.Conn, net.Conn, error) {
	return dialBounded(ctx, server, trust, dialer, nil, nil, true, true, nil)
}

func dialProxy(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind *SealedBind, proxy bool, machine *MachineBind) (*ldap.Conn, net.Conn, error) {
	return dialBounded(ctx, server, trust, dialer, wrap, bind, proxy, false, machine)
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

func dialBounded(ctx context.Context, server string, trust *tls.Config, dialer Dialer, wrap func(net.Conn) net.Conn, bind *SealedBind, proxy, administrative bool, machine *MachineBind) (*ldap.Conn, net.Conn, error) {
	transferred := false
	if bind != nil {
		defer func() {
			if !transferred {
				_ = bind.Client.DeleteSecContext()
			}
		}()
	}
	endpoint, err := Endpoint(server)
	if err != nil {
		return nil, nil, err
	}
	if bind != nil {
		index := strings.LastIndexByte(bind.SPN, '@')
		if index < 0 || index == len(bind.SPN)-1 || !strings.EqualFold(bind.SPN[:index], "ldap/"+strings.TrimSuffix(endpoint.Hostname(), ".")) {
			return nil, nil, &ProtectionError{Host: endpoint.Hostname(), Err: errors.New("sealed LDAP SPN must identify the connected DC and target realm")}
		}
	}
	if machine != nil {
		if err := validateMachineSPN(machine.SPN, endpoint.Hostname()); err != nil {
			return nil, nil, err
		}
	}
	useTLS := bind == nil && (machine == nil || machine.Protection == "tls")
	if !useTLS && endpoint.Scheme != "ldap" {
		return nil, nil, &ProtectionError{Host: endpoint.Hostname(), Err: errors.New("GSS-only LDAP requires ldap://; select tls for ldaps://")}
	}
	var verifiedTLS *tls.Config
	if useTLS {
		if trustErr := validateDialTrust(endpoint.Hostname(), trust); trustErr != nil {
			return nil, nil, trustErr
		}
		verifiedTLS = trust
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	port := endpoint.Port()
	if port == "" {
		port = "389"
		if endpoint.Scheme == "ldaps" {
			port = "636"
		}
	}
	options, _ := ctx.Value(optionsKey{}).(Options)
	proxy = proxy || options.ProxyFrames
	if dialer == nil {
		dialer = options.DefaultDialer
		if dialer == nil {
			dialer = &net.Dialer{Timeout: 2 * time.Second}
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	address := net.JoinHostPort(endpoint.Hostname(), port)
	var raw net.Conn
	if observed, ok := dialer.(interface {
		DialObserved(context.Context, string, string, observe.Hooks) (net.Conn, error)
	}); ok {
		raw, err = observed.DialObserved(dialCtx, "tcp", address, options.Hooks)
	} else {
		work, finish := options.Hooks.StartAttempt(dialCtx, observe.ConnectionTrace,
			observe.ExchangeEvent{Protocol: "ldap", Request: "connect", Server: address, Transport: "tcp"})
		raw, err = dialer.DialContext(work, "tcp", address)
		peer := ""
		if raw != nil && raw.RemoteAddr() != nil {
			peer = raw.RemoteAddr().String()
		}
		finish(peer, false, err)
	}
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("LDAP transport connect: %w", err)
	}
	owned := raw
	fail := func(err error) (*ldap.Conn, net.Conn, error) { return nil, nil, errors.Join(err, owned.Close()) }
	if options.CheckRemote != nil {
		if err := options.CheckRemote(raw); err != nil {
			return fail(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	if total, ok := ctx.Deadline(); ok {
		if options.OperationTimeout > 0 || total.Before(deadline) {
			deadline = total
		}
	}
	if err := raw.SetDeadline(deadline); err != nil {
		return fail(err)
	}
	stop := transportconn.CloseOnCancel(ctx, raw)
	defer stop()
	if options.Mutation != nil {
		raw = &mutationPhysicalConn{Conn: raw, tracker: options.Mutation}
	}
	var bounded net.Conn
	if options.WrapWrite != nil {
		bounded = options.WrapWrite(raw)
	} else {
		bounded = &writeDeadlineConn{Conn: raw, timeout: options.OperationTimeout}
	}
	if wrap != nil {
		bounded = wrap(bounded)
	}
	owned = bounded
	if verifiedTLS != nil && endpoint.Scheme == "ldap" {
		startCtx, finish := options.Hooks.StartOperation(ctx, "ldap_start_tls")
		err := negotiateStartTLS(handshakeObservation(startCtx, bounded, options.Hooks, address))
		finish(err)
		if err != nil {
			if ctx.Err() != nil {
				return fail(ctx.Err())
			}
			return fail(protectionFailure(verifiedTLS.ServerName, err))
		}
	}
	var tlsState *tls.ConnectionState
	if verifiedTLS != nil {
		secure := tls.Client(bounded, verifiedTLS.Clone())
		owned = secure
		work, finish := options.Hooks.StartOperation(ctx, "ldap_tls")
		err := secure.HandshakeContext(work)
		finish(err)
		if err != nil {
			if ctx.Err() != nil {
				return fail(ctx.Err())
			}
			return fail(protectionFailure(verifiedTLS.ServerName, err))
		}
		bounded = secure
		state := secure.ConnectionState()
		tlsState = &state
	}
	if machine != nil {
		bindCtx, finish := options.Hooks.StartOperation(ctx, "ldap_bind")
		client, err := machine.NewContext(bindCtx, tlsState)
		if err != nil || client == nil {
			if client != nil {
				err = errors.Join(err, client.DeleteSecContext())
			}
			if err == nil {
				err = errors.New("machine LDAP factory returned no security context")
			}
			finish(err)
			return fail(err)
		}
		protected, err := negotiateMachineBind(handshakeObservation(bindCtx, bounded, options.Hooks, address), client, machine.SPN, machine.Protection)
		finish(err)
		if err != nil {
			if ctx.Err() != nil {
				return fail(ctx.Err())
			}
			return fail(protectionFailure(endpoint.Hostname(), err))
		}
		bounded, owned = protected, protected
	}
	if bind != nil {
		bindCtx, finish := options.Hooks.StartOperation(ctx, "ldap_bind")
		sealed, err := negotiateSealedBind(handshakeObservation(bindCtx, bounded, options.Hooks, address), bind.Client, bind.SPN)
		finish(err)
		if err != nil {
			if ctx.Err() != nil {
				return fail(ctx.Err())
			}
			return fail(protectionFailure(endpoint.Hostname(), err))
		}
		bounded, owned = sealed, sealed
	}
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
		timeout = 2 * time.Second
	}
	conn.SetTimeout(timeout)
	stop()
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, nil, ctx.Err()
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	transferred = true
	return conn, raw, nil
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
	var network net.Error
	if errors.As(err, &network) {
		return fmt.Errorf("LDAP TLS transport: %w", err)
	}
	return &ProtectionError{Host: host, Err: err}
}
