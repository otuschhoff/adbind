// Package pki provides a high-level Active Directory Certificate Services (ADCS)
// client covering MS-WCCE, MS-ICPR, MS-CSRA, MS-OCSPA, and MS-XCEP.
package pki

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pki/internal/dcerpc"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/iactivation/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/iobjectexporter/v0"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dtyp"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/erref/hresult"
	_ "github.com/otuschhoff/adbind/pki/internal/msrpc/erref/win32" // Register Win32 RPC error descriptions.
	krbclient "github.com/otuschhoff/gokrb5/v9/client"
)

// DefaultTimeout is the default network and RPC timeout for PKI operations.
const DefaultTimeout = 15 * time.Second

const (
	protocolSeqNCACNIPTCP  uint16 = 7
	protocolNameNCACNIPTCP        = "ncacn_ip_tcp"
	dcomEndpointPort              = "135"
	defaultRPCService             = "HOST"
	closeTimeout                  = 3 * time.Second
)

// Sentinel errors returned by package pki for programmatic inspection via errors.Is.
var (
	ErrNoEnrollmentServices = errors.New("no ADCS enrollment services found in Active Directory")
	ErrAmbiguousCA          = errors.New("multiple matching ADCS CAs found")
	ErrWeakKey              = errors.New("key strength below recommended minimum")
	ErrUnknownColumn        = errors.New("unknown CA database column")
)

// AuthProvider selects the DCE/RPC GSS security provider.
type AuthProvider string

const (
	// AuthKerberos uses raw Kerberos 5 (RPC_C_AUTHN_GSS_KERBEROS).
	AuthKerberos AuthProvider = "krb5"
	// AuthSPNEGO uses SPNEGO (RPC_C_AUTHN_GSS_NEGOTIATE).
	AuthSPNEGO AuthProvider = "spnego"
)

// AuthLevel selects the DCE/RPC packet protection level.
type AuthLevel string

const (
	// AuthLevelPrivacy encrypts and signs RPC packets (PKT_PRIVACY).
	AuthLevelPrivacy AuthLevel = "privacy"
	// AuthLevelIntegrity signs RPC packets without encryption (PKT_INTEGRITY).
	AuthLevelIntegrity AuthLevel = "integrity"
	// AuthLevelConnect authenticates the connection without per-packet protection.
	AuthLevelConnect AuthLevel = "connect"
)

// Options configures a PKI RPC/DCOM session.
// Set either Kerberos (gokrb5 client) or UseSSPI (Windows native SSPI).
type Options struct {
	Host     string
	CA       string
	SPN      string
	Auth     AuthProvider
	Level    AuthLevel
	Timeout  time.Duration
	Logger   *slog.Logger
	Kerberos *krbclient.Client
	UseSSPI  bool
}

// ParseAuthProvider parses a CLI/config authentication provider name.
func ParseAuthProvider(raw string) (AuthProvider, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "krb5", "kerberos":
		return AuthKerberos, nil
	case "spnego", "negotiate":
		return AuthSPNEGO, nil
	default:
		return "", fmt.Errorf("unsupported auth provider %q (want krb5 or spnego)", raw)
	}
}

// ParseAuthLevel parses a CLI/config authentication level name.
func ParseAuthLevel(raw string) (AuthLevel, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "privacy", "seal":
		return AuthLevelPrivacy, nil
	case "integrity", "sign":
		return AuthLevelIntegrity, nil
	case "connect":
		return AuthLevelConnect, nil
	default:
		return "", fmt.Errorf("unsupported auth level %q (want privacy, integrity, or connect)", raw)
	}
}

//nolint:gochecknoglobals // Shared discard logger avoids per-session allocations when Options.Logger is nil.
var discardLogger = slog.New(slog.DiscardHandler)

func (o Options) effectiveLogger() *slog.Logger {
	if o.Logger != nil {
		return o.Logger
	}
	return discardLogger
}

func effectiveTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultTimeout
	}
	return d
}

func safeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (o Options) rpcSecurityOptions(defaultService, host string) ([]dcerpc.Option, error) {
	if !o.UseSSPI && o.Kerberos == nil {
		return nil, errors.New("kerberos client or UseSSPI is required")
	}

	var authType dcerpc.AuthType
	switch o.Auth {
	case "", AuthKerberos:
		authType = dcerpc.AuthTypeKerberos
	case AuthSPNEGO:
		authType = dcerpc.AuthTypeGSSNegotiate
	default:
		return nil, fmt.Errorf("unsupported auth provider %q", o.Auth)
	}

	var authLevel dcerpc.AuthLevel
	switch o.Level {
	case "", AuthLevelPrivacy:
		authLevel = dcerpc.AuthLevelPktPrivacy
	case AuthLevelIntegrity:
		authLevel = dcerpc.AuthLevelPktIntegrity
	case AuthLevelConnect:
		authLevel = dcerpc.AuthLevelConnect
	default:
		return nil, fmt.Errorf("unsupported auth level %q", o.Level)
	}

	spn := strings.TrimSpace(o.SPN)
	if spn == "" {
		spn = defaultService + "/" + host
	}

	credOpt := dcerpc.WithKerberos(o.Kerberos)
	if o.UseSSPI {
		credOpt = dcerpc.WithSSPI()
	}

	return []dcerpc.Option{
		credOpt,
		dcerpc.WithSecurityProvider(authType),
		dcerpc.WithSecurityLevel(authLevel),
		dcerpc.WithTargetName(spn),
		dcerpc.WithLogger(o.effectiveLogger()),
	}, nil
}

type dcomActivation struct {
	host       string
	timeout    time.Duration
	epmConn    dcerpc.Conn
	dcomConn   dcerpc.Conn
	comVersion *dcom.COMVersion
	ipids      []*dcom.IPID
	secOpts    []dcerpc.Option
	srvAlive   *iobjectexporter.ServerAlive2Response
	logger     *slog.Logger
}

func (a *dcomActivation) close(ctx context.Context) {
	if a == nil {
		return
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(safeContext(ctx)), closeTimeout)
	defer cancel()
	if a.dcomConn != nil {
		if err := a.dcomConn.Close(closeCtx); err != nil && a.logger != nil {
			a.logger.Debug("close DCOM OXID connection", "host", a.host, "err", err)
		}
	}
	if a.epmConn != nil {
		if err := a.epmConn.Close(closeCtx); err != nil && a.logger != nil {
			a.logger.Debug("close DCOM EPM connection", "host", a.host, "err", err)
		}
	}
}

func openDCOM(ctx context.Context, opts Options, clsid *dtyp.GUID, iids []*dcom.IID) (*dcomActivation, error) {
	ctx = safeContext(ctx)
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return nil, errors.New("target host is required")
	}
	secOpts, err := opts.rpcSecurityOptions(defaultRPCService, host)
	if err != nil {
		return nil, err
	}

	timeout := effectiveTimeout(opts.Timeout)
	epmConn, err := dcerpc.Dial(ctx, net.JoinHostPort(host, dcomEndpointPort), dcerpc.WithTimeout(timeout))
	if err != nil {
		return nil, fmt.Errorf("dial DCOM port %s on %q: %w", dcomEndpointPort, host, err)
	}

	act := &dcomActivation{
		host:    host,
		timeout: timeout,
		epmConn: epmConn,
		secOpts: secOpts,
		logger:  opts.effectiveLogger(),
	}
	cleanup := true
	defer func() {
		if cleanup {
			act.close(ctx)
		}
	}()

	iox, err := iobjectexporter.NewObjectExporterClient(ctx, epmConn, secOpts...)
	if err != nil {
		return nil, fmt.Errorf("bind IObjectExporter: %w", err)
	}
	srv, err := iox.ServerAlive2(ctx, &iobjectexporter.ServerAlive2Request{})
	if err != nil {
		return nil, fmt.Errorf("IObjectExporter::ServerAlive2: %w", err)
	}
	if srv == nil {
		return nil, errors.New("IObjectExporter::ServerAlive2 returned nil response")
	}
	act.srvAlive = srv
	act.comVersion = srv.COMVersion

	if clsid == nil || len(iids) == 0 {
		cleanup = false
		return act, nil
	}

	if err := activateDCOMClass(ctx, act, clsid, iids, timeout); err != nil {
		return nil, err
	}
	cleanup = false
	return act, nil
}

func activateDCOMClass(ctx context.Context, act *dcomActivation, clsid *dtyp.GUID, iids []*dcom.IID, timeout time.Duration) error {
	iact, err := iactivation.NewActivationClient(ctx, act.epmConn, act.secOpts...)
	if err != nil {
		return fmt.Errorf("bind IActivation: %w", err)
	}

	resp, err := iact.RemoteActivation(ctx, &iactivation.RemoteActivationRequest{
		ORPCThis:                   &dcom.ORPCThis{Version: act.comVersion},
		ClassID:                    clsid,
		IIDs:                       iids,
		RequestedProtocolSequences: []uint16{protocolSeqNCACNIPTCP},
	})
	if err != nil {
		return fmt.Errorf("IActivation::RemoteActivation: %w", err)
	}
	if resp == nil {
		return errors.New("IActivation::RemoteActivation returned nil response")
	}
	if resp.HResult != 0 {
		return fmt.Errorf("RemoteActivation HRESULT: %w", hresult.FromCode(uint32(resp.HResult))) //nolint:gosec // HRESULT is a 32-bit bitmask wire value.
	}
	if len(resp.InterfaceData) < len(iids) {
		return fmt.Errorf("RemoteActivation returned %d interfaces, want %d", len(resp.InterfaceData), len(iids))
	}
	// MS-DCOM §3.1.2.5.1.1: pResults MUST contain one HRESULT per requested IID.
	if len(resp.Results) < len(iids) {
		return fmt.Errorf("RemoteActivation returned %d interface results, want %d", len(resp.Results), len(iids))
	}
	for i := range iids {
		if hr := resp.Results[i]; hr != 0 {
			return fmt.Errorf("RemoteActivation interface[%d] HRESULT: %w", i, hresult.FromCode(uint32(hr))) //nolint:gosec // HRESULT is a 32-bit bitmask wire value.
		}
	}

	act.ipids = make([]*dcom.IPID, len(iids))
	for i := range iids {
		if resp.InterfaceData[i] == nil {
			return fmt.Errorf("RemoteActivation returned nil interface data at index %d", i)
		}
		ipid := resp.InterfaceData[i].IPID()
		if ipid == nil {
			return fmt.Errorf("RemoteActivation returned nil IPID at index %d", i)
		}
		act.ipids[i] = ipid
	}

	if resp.OXIDBindings == nil {
		return errors.New("RemoteActivation returned nil OXID bindings")
	}
	tcpEndpoints := resp.OXIDBindings.EndpointsByProtocol(protocolNameNCACNIPTCP)
	if len(tcpEndpoints) == 0 {
		return errors.New("RemoteActivation returned no ncacn_ip_tcp OXID bindings")
	}

	dialOpts := make([]dcerpc.Option, 0, len(tcpEndpoints)+1)
	dialOpts = append(dialOpts, dcerpc.WithTimeout(timeout))
	dialOpts = append(dialOpts, tcpEndpoints...)

	dcomConn, err := dcerpc.Dial(ctx, act.host, dialOpts...)
	if err != nil {
		return fmt.Errorf("dial DCOM OXID endpoint: %w", err)
	}
	act.dcomConn = dcomConn
	return nil
}
