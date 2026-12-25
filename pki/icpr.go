package pki

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pki/internal/dcerpc"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/dcom/wcce"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/epm/epm/v3"
	"github.com/otuschhoff/adbind/pki/internal/msrpc/icpr/icertpassage/v0"
	"github.com/otuschhoff/adbind/pki/internal/smb2"
)

// DefaultICPREndpoint is the standard named-pipe binding for MS-ICPR.
const DefaultICPREndpoint = `ncacn_np:[\pipe\cert]`

const (
	icprEndpointEPM       = "epm"
	icprNamedPipePrefix   = "ncacn_np:"
	icprDefaultSMBService = "cifs/"
)

// HRESULTInvalidArg is E_INVALIDARG (0x80070057), the expected disposition when
// probing ICertPassage::CertServerRequest with an empty CSR.
const HRESULTInvalidArg uint32 = 0x80070057

// ICPRSession is an active MS-ICPR RPC session (ICertPassage::CertServerRequest).
type ICPRSession struct {
	host   string
	ca     string
	client icertpassage.CertPassageClient
	conn   dcerpc.Conn
	logger *slog.Logger
}

// OpenICPR dials and binds ICertPassage over SMB2 named pipe (default) or EPM.
func OpenICPR(ctx context.Context, opts Options, endpoint, smbSPN string) (*ICPRSession, error) {
	ctx = safeContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("open ICPR canceled: %w", err)
	}
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return nil, errors.New("target host is required")
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = DefaultICPREndpoint
	}

	secOpts, err := opts.rpcSecurityOptions(defaultRPCService, host)
	if err != nil {
		return nil, err
	}

	timeout := effectiveTimeout(opts.Timeout)
	dialOpts, err := buildICPRDialOptions(ctx, host, endpoint, smbSPN, timeout, opts)
	if err != nil {
		return nil, err
	}

	conn, err := dcerpc.Dial(ctx, host, dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("dial ICPR host %q: %w", host, err)
	}

	logger := opts.effectiveLogger()
	cli, err := icertpassage.NewCertPassageClient(ctx, conn, secOpts...)
	if err != nil {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
		defer cancel()
		if closeErr := conn.Close(closeCtx); closeErr != nil {
			logger.Debug("close ICPR connection after bind failure", "host", host, "err", closeErr)
		}
		return nil, fmt.Errorf("bind ICertPassage: %w", err)
	}

	return &ICPRSession{
		host:   host,
		ca:     strings.TrimSpace(opts.CA),
		client: cli,
		conn:   conn,
		logger: logger,
	}, nil
}

// Close closes the underlying RPC connection.
func (s *ICPRSession) Close(ctx context.Context) {
	if s == nil || s.conn == nil {
		return
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(safeContext(ctx)), closeTimeout)
	defer cancel()
	if err := s.conn.Close(closeCtx); err != nil && s.logger != nil {
		s.logger.Debug("close ICPR connection", "host", s.host, "err", err)
	}
}

// Host returns the target CA server hostname.
func (s *ICPRSession) Host() string {
	if s == nil {
		return ""
	}
	return s.host
}

// CA returns the configured CA authority name.
func (s *ICPRSession) CA() string {
	if s == nil {
		return ""
	}
	return s.ca
}

func buildICPRDialOptions(ctx context.Context, host, endpoint, smbSPN string, timeout time.Duration, opts Options) ([]dcerpc.Option, error) {
	endpoint = strings.TrimSpace(endpoint)
	dialOpts := []dcerpc.Option{dcerpc.WithTimeout(timeout)}
	if strings.EqualFold(endpoint, icprEndpointEPM) {
		return append(dialOpts, epm.EndpointMapper(ctx, host, dcerpc.WithTimeout(timeout))), nil
	}
	dialOpts = append(dialOpts, dcerpc.WithEndpoint(endpoint))
	if !strings.HasPrefix(strings.ToLower(endpoint), icprNamedPipePrefix) {
		return dialOpts, nil
	}
	if opts.Kerberos == nil {
		return nil, errors.New("ICPR over SMB2 named pipe requires a Kerberos client (use endpoint \"epm\" for SSPI)")
	}
	cifsSPN := strings.TrimSpace(smbSPN)
	if cifsSPN == "" {
		cifsSPN = icprDefaultSMBService + host
	}
	return append(dialOpts, dcerpc.WithSMBDialer(
		smb2.NewDialer(smb2.WithSign(), smb2.WithKerberos(opts.Kerberos, cifsSPN)),
	)), nil
}

// ICPRProbeResult holds the response of a read-only ICPR empty-CSR probe.
type ICPRProbeResult struct {
	RequestID          uint32
	Disposition        uint32
	DispositionMessage string
	ReturnCode         uint32
	CallErr            error
}

// IsExpectedEmptyCSRRejection reports whether the CA accepted the authenticated
// RPC and returned the expected E_INVALIDARG disposition for an empty CSR.
func (r *ICPRProbeResult) IsExpectedEmptyCSRRejection() bool {
	return r != nil && r.ReturnCode == 0 && r.Disposition == HRESULTInvalidArg
}

// Probe sends an authenticated empty-CSR CertServerRequest to verify transport and authority.
func (s *ICPRSession) Probe(ctx context.Context) (*ICPRProbeResult, error) {
	if s == nil || s.client == nil {
		return nil, errors.New("ICPR session is not initialized")
	}
	ctx = safeContext(ctx)
	attrBlob, err := encodeUTF16LEBlob("")
	if err != nil {
		return nil, err
	}
	resp, callErr := s.client.CertServerRequest(ctx, &icertpassage.CertServerRequestRequest{
		Flags:      CRInEncodeAny,
		Authority:  s.ca,
		RequestID:  0,
		Attributes: attrBlob,
		Request:    &wcce.CertTransportBlob{},
	})
	if resp == nil && callErr != nil {
		return nil, fmt.Errorf("ICertPassage::CertServerRequest probe: %w", callErr)
	}
	out := &ICPRProbeResult{CallErr: callErr}
	if resp != nil {
		out.RequestID = resp.RequestID
		out.Disposition = resp.Disposition
		if resp.DispositionMessage != nil {
			out.DispositionMessage = decodeUTF16LEBytes(resp.DispositionMessage.Buffer)
		}
		out.ReturnCode = resp.Return
	}
	return out, nil
}

// Request calls ICertPassage::CertServerRequest.
func (s *ICPRSession) Request(ctx context.Context, flags, requestID uint32, attributes string, csrDER []byte) (EnrollResult, error) {
	if s == nil || s.client == nil {
		return EnrollResult{}, errors.New("ICPR session is not initialized")
	}
	if len(csrDER) > maxCSRFileBytes {
		return EnrollResult{}, fmt.Errorf("CSR payload size %d exceeds maximum %d bytes", len(csrDER), maxCSRFileBytes)
	}
	ctx = safeContext(ctx)
	attrBlob, err := encodeUTF16LEBlob(attributes)
	if err != nil {
		return EnrollResult{}, err
	}
	resp, err := s.client.CertServerRequest(ctx, &icertpassage.CertServerRequestRequest{
		Flags:      flags,
		Authority:  s.ca,
		RequestID:  requestID,
		Attributes: attrBlob,
		Request:    &wcce.CertTransportBlob{Length: uint32(len(csrDER)), Buffer: csrDER}, //nolint:gosec // Bounded by maxCSRFileBytes above.
	})
	if err != nil {
		return EnrollResult{}, fmt.Errorf("ICertPassage::CertServerRequest: %w", err)
	}
	if resp == nil {
		return EnrollResult{}, errors.New("ICertPassage::CertServerRequest returned nil response")
	}
	return enrollResultFromBlobs(resp.RequestID, resp.Disposition, resp.DispositionMessage, resp.EncodedCert), nil
}
