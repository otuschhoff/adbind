package krbdiag

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	diagnosticProxyURL       = "https://krbdiag.invalid/kerberos"
	diagnosticKDCMax         = 16 << 20 // Also the pinned client's KKDCP response limit.
	diagnosticKDCTimeout     = 5 * time.Second
	defaultRenewLifetime     = 24 * time.Hour
	tcpFrameHeaderSize       = 4
	diagnosticKDCUDPMaxBytes = 4096
)

type diagnosticKerberos struct {
	*client.Client
	transport *diagnosticKDCTransport
}

type diagnosticKDCTransport struct {
	routes     []krbconfig.Realm
	preference int
	hooks      observe.Hooks

	mu      sync.Mutex
	active  context.Context
	wireErr error
}

func configureDiagnosticProfile(cfg *krbconfig.Config) {
	if cfg == nil {
		return
	}
	enctypes := []string{"aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"}
	enctypeIDs := []int32{etypeid.AES256_CTS_HMAC_SHA1_96, etypeid.AES128_CTS_HMAC_SHA1_96}
	cfg.LibDefaults.AllowWeakCrypto = false
	cfg.LibDefaults.DefaultTGSEnctypes = enctypes
	cfg.LibDefaults.DefaultTktEnctypes = append([]string(nil), enctypes...)
	cfg.LibDefaults.PermittedEnctypes = append([]string(nil), enctypes...)
	cfg.LibDefaults.DefaultTGSEnctypeIDs = enctypeIDs
	cfg.LibDefaults.DefaultTktEnctypeIDs = append([]int32(nil), enctypeIDs...)
	cfg.LibDefaults.PermittedEnctypeIDs = append([]int32(nil), enctypeIDs...)
	cfg.LibDefaults.Canonicalize = true
	if cfg.LibDefaults.RenewLifetime == 0 {
		cfg.LibDefaults.RenewLifetime = cfg.LibDefaults.TicketLifetime
		if cfg.LibDefaults.RenewLifetime == 0 {
			cfg.LibDefaults.RenewLifetime = defaultRenewLifetime
		}
	}
	cfg.LibDefaults.DNSLookupKDC = false
}

func newDiagnosticKerberos(appLogger *logging.Logger, user, realm string, kt *keytab.Keytab, cfg *krbconfig.Config, logger *log.Logger) (*diagnosticKerberos, error) {
	if cfg == nil {
		return nil, errors.New("diagnostic kerberos requires configuration")
	}
	copyConfig := *cfg
	copyConfig.Realms = slices.Clone(cfg.Realms)
	cfg = &copyConfig
	configureDiagnosticProfile(cfg)
	hooks := observe.Hooks{
		Exchange: func(_ context.Context, event observe.ExchangeEvent) {
			if appLogger != nil {
				appLogger.Debugf("KDC exchange server=%s transport=%s outcome=%s reason=%s duration=%s",
					event.Server, event.Transport, event.Outcome, event.Reason, event.Duration)
			}
		},
	}
	transport := &diagnosticKDCTransport{routes: slices.Clone(cfg.Realms), preference: cfg.LibDefaults.UDPPreferenceLimit, hooks: hooks}
	for i, route := range transport.routes {
		if len(route.KDC) != 1 {
			return nil, fmt.Errorf("expected one diagnostic kdc for realm %q", route.Realm)
		}
		host, port, err := net.SplitHostPort(route.KDC[0])
		if err != nil {
			return nil, fmt.Errorf("parse diagnostic kdc for realm %q: %w", route.Realm, err)
		}
		if host == "" || port == "" {
			return nil, fmt.Errorf("incomplete diagnostic kdc address for realm %q", route.Realm)
		}
		cfg.Realms[i].KDC = []string{diagnosticProxyURL}
	}
	// The adapter owns native fallback. Prevent the library from submitting
	// the same envelope again via its second transport branch.
	cfg.LibDefaults.DNSLookupKDC = false
	cfg.LibDefaults.UDPPreferenceLimit = 1
	var clientLogger *slog.Logger
	if logger != nil {
		clientLogger = slog.New(&logLoggerSlogHandler{logger: logger})
	}
	cl, err := client.NewWithKeytab(
		user,
		realm,
		kt,
		cfg,
		client.DisablePAReqEncPARep(true),
		client.Logger(clientLogger),
		client.KKDCPClient(&http.Client{Transport: transport}),
	)
	if err != nil {
		return nil, fmt.Errorf("create diagnostic Kerberos client: %w", err)
	}
	return &diagnosticKerberos{Client: cl, transport: transport}, nil
}

type logLoggerSlogHandler struct {
	logger *log.Logger
}

func (h *logLoggerSlogHandler) Enabled(context.Context, slog.Level) bool {
	return h != nil && h.logger != nil
}

func (h *logLoggerSlogHandler) Handle(_ context.Context, record slog.Record) error {
	if h == nil || h.logger == nil {
		return nil
	}
	var b strings.Builder
	b.WriteString(record.Message)
	record.Attrs(func(attr slog.Attr) bool {
		fmt.Fprintf(&b, " %s=%s", attr.Key, attr.Value.String())
		return true
	})
	h.logger.Print(b.String())
	return nil
}

func (h *logLoggerSlogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *logLoggerSlogHandler) WithGroup(string) slog.Handler      { return h }

func (c *diagnosticKerberos) login(ctx context.Context) error {
	return diagnosticLogin(ctx, func() error { return c.transport.run(ctx, c.Login) })
}

func (c *diagnosticKerberos) serviceTicket(ctx context.Context, spn string) (messages.Ticket, types.EncryptionKey, error) {
	return diagnosticServiceTicket(ctx, spn, func(spn string) (messages.Ticket, types.EncryptionKey, error) {
		var ticket messages.Ticket
		var key types.EncryptionKey
		err := c.transport.run(ctx, func() error {
			gotTicket, gotKey, err := c.GetServiceTicket(spn)
			ticket, key = gotTicket, gotKey
			if err != nil {
				return fmt.Errorf("acquire kerberos service ticket: %w", err)
			}
			return nil
		})
		return ticket, key, err
	})
}

// run admits wire work only while a synchronous diagnostic ticket call is
// active. Cancel and join any in-flight RoundTrip before releasing the lease.
func (t *diagnosticKDCTransport) run(ctx context.Context, call func() error) (resultErr error) {
	ctx, cancel := context.WithCancel(ctx)
	t.mu.Lock()
	if t.active != nil {
		t.mu.Unlock()
		cancel()
		return errors.New("diagnostic kerberos ticket call already active")
	}
	t.active = ctx
	t.wireErr = nil
	t.mu.Unlock()
	defer func() {
		cancel()
		t.mu.Lock()
		defer t.mu.Unlock()
		if resultErr != nil && t.wireErr != nil {
			// The pinned client flattens causes at several exchange boundaries.
			resultErr = errors.Join(resultErr, t.wireErr)
		}
		t.active, t.wireErr = nil, nil
	}()
	return call()
}

// RoundTrip unwraps an in-process envelope, never making an HTTP request.
func (t *diagnosticKDCTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active == nil {
		return nil, errors.Join(errors.New("diagnostic kerberos exchange requires an active ticket call"), closeDiagnosticEnvelope(req))
	}
	if err := diagnosticContextError(t.active); err != nil {
		return nil, errors.Join(err, closeDiagnosticEnvelope(req))
	}

	res, err := t.relay(t.active, req)
	t.wireErr = errors.Join(res.wireErr, err)
	return res.resp, err
}

type diagnosticRelayResult struct {
	resp    *http.Response
	wireErr error
}

func (t *diagnosticKDCTransport) relay(ctx context.Context, req *http.Request) (diagnosticRelayResult, error) {
	envelope, payload, err := readDiagnosticEnvelope(req)
	if err != nil {
		return diagnosticRelayResult{}, err
	}

	// The exchange destination can differ from the requested service realm.
	// Use the envelope filled by the client, not the inner request realm.
	var address string
	for _, route := range t.routes {
		if types.RealmEqual(route.Realm, envelope.TargetDomain) {
			address = route.KDC[0]
		}
	}
	if address == "" {
		return diagnosticRelayResult{}, fmt.Errorf("no diagnostic kdc for realm %q", envelope.TargetDomain)
	}
	started := time.Now()
	reply, wireErr := exchangeDiagnosticKDC(ctx, address, payload, t.preference)
	t.hooks.Exchanged(ctx, observe.ExchangeEvent{
		Protocol: "kerberos",
		Request:  "kdc_exchange",
		Server:   address,
		Address:  address,
	}, started, wireErr)
	if len(reply) == 0 {
		return diagnosticRelayResult{}, wireErr
	}
	if _, isKRBError := errors.AsType[messages.KRBError](wireErr); wireErr != nil && !isKRBError {
		return diagnosticRelayResult{}, wireErr
	}
	proxyReply, err := types.NewKDCProxyMessage(reply, envelope.TargetDomain, 0)
	if err != nil {
		return diagnosticRelayResult{wireErr: wireErr}, fmt.Errorf("frame diagnostic kerberos reply: %w", err)
	}
	encoded, err := proxyReply.Marshal()
	if err != nil {
		return diagnosticRelayResult{wireErr: wireErr}, fmt.Errorf("encode diagnostic kerberos reply: %w", err)
	}
	if len(encoded) > diagnosticKDCMax {
		return diagnosticRelayResult{wireErr: wireErr}, errors.New("oversized diagnostic kerberos reply envelope")
	}
	return diagnosticRelayResult{
		resp: &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/kerberos"}},
			Body:       io.NopCloser(bytes.NewReader(encoded)),
			Request:    req,
		},
		wireErr: wireErr,
	}, nil
}

func readDiagnosticEnvelope(req *http.Request) (types.KDCProxyMessage, []byte, error) {
	var envelope types.KDCProxyMessage
	if req == nil || req.URL == nil || req.Body == nil {
		return envelope, nil, errors.New("missing diagnostic kerberos envelope request")
	}
	if req.Method != http.MethodPost || req.URL.String() != diagnosticProxyURL {
		err := errors.New("unexpected diagnostic kerberos envelope destination")
		return envelope, nil, errors.Join(err, closeDiagnosticEnvelope(req))
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, diagnosticKDCMax+1))
	if readErr := errors.Join(err, closeDiagnosticEnvelope(req)); readErr != nil {
		return envelope, nil, fmt.Errorf("read diagnostic kerberos envelope: %w", readErr)
	}
	if len(body) > diagnosticKDCMax {
		return envelope, nil, errors.New("oversized diagnostic kerberos envelope")
	}
	if decodeErr := envelope.Unmarshal(body); decodeErr != nil {
		return envelope, nil, fmt.Errorf("decode diagnostic kerberos envelope: %w", decodeErr)
	}
	payload, err := envelope.KerberosMessage()
	if err != nil {
		return envelope, nil, fmt.Errorf("decode diagnostic kerberos request: %w", err)
	}
	if len(payload) == 0 {
		return envelope, nil, errors.New("empty diagnostic kerberos request")
	}
	return envelope, payload, nil
}

func closeDiagnosticEnvelope(req *http.Request) error {
	if req == nil || req.Body == nil {
		return nil
	}
	if err := req.Body.Close(); err != nil {
		return fmt.Errorf("close diagnostic kerberos envelope: %w", err)
	}
	return nil
}

// exchangeDiagnosticKDC keeps the library's inclusive UDP threshold and its
// asymmetric fallback rules. A KRB error stays on the wire for the client to
// process (including preauthentication and referrals).
func exchangeDiagnosticKDC(ctx context.Context, address string, payload []byte, preference int) ([]byte, error) {
	first, second := "tcp", "udp"
	switch {
	case preference == 1:
		second = ""
	case len(payload) <= preference:
		first, second = second, first
	}
	reply, err := attemptDiagnosticKDC(ctx, first, address, payload)
	krbErr, isKRBError := errors.AsType[messages.KRBError](err)
	canFallback := (len(reply) == 0 && err != nil) ||
		(isKRBError && first == "udp" && krbErr.ErrorCode == errorcode.KRB_ERR_RESPONSE_TOO_BIG)
	if second == "" || !canFallback || ctx.Err() != nil {
		return reply, err
	}
	nextReply, nextErr := attemptDiagnosticKDC(ctx, second, address, payload)
	if nextErr == nil {
		return nextReply, nil
	}
	// If cancellation prevents the fallback from dispatching, retain the
	// previous reply as secondary evidence, along with the transport failure.
	return nextReply, errors.Join(nextErr, err)
}

func attemptDiagnosticKDC(ctx context.Context, network, address string, payload []byte) ([]byte, error) {
	if err := diagnosticContextError(ctx); err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: diagnosticKDCTimeout}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("dial diagnostic kdc %s %q: %w", network, address, err)
	}
	reply, err := exchangeDiagnosticKDCSocket(ctx, conn, network, payload)
	if err != nil {
		err = fmt.Errorf("exchange with diagnostic kdc %s %q: %w", network, address, err)
	}
	return reply, err
}

func exchangeDiagnosticKDCSocket(ctx context.Context, conn net.Conn, network string, payload []byte) (_ []byte, resultErr error) {
	var closeErr error
	drained := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(drained)
		closeErr = conn.Close()
	})
	defer func() {
		if stop() {
			closeErr = conn.Close()
		} else {
			<-drained
		}
		if closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close diagnostic kdc socket: %w", closeErr))
		}
	}()
	deadline := time.Now().Add(diagnosticKDCTimeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set diagnostic kdc socket deadline: %w", err)
	}
	if err := diagnosticContextError(ctx); err != nil {
		return nil, err
	}
	var reply []byte
	var err error
	if network == "tcp" {
		reply, err = diagnosticKDCTCP(conn, payload)
	} else {
		reply, err = diagnosticKDCUDP(conn, payload)
	}
	if err != nil {
		return nil, errors.Join(err, diagnosticContextError(ctx))
	}
	var krbErr messages.KRBError
	if err := krbErr.Unmarshal(reply); err == nil {
		return reply, krbErr
	}
	return reply, nil
}

func diagnosticKDCTCP(conn net.Conn, payload []byte) ([]byte, error) {
	var header [tcpFrameHeaderSize]byte
	if len(payload) == 0 || len(payload) > diagnosticKDCMax {
		return nil, fmt.Errorf("invalid diagnostic kerberos tcp request length %d", len(payload))
	}
	binary.BigEndian.PutUint32(header[:], uint32(len(payload))) //nolint:gosec // Length is bounded to 16 MiB above.
	buffers := net.Buffers{header[:], payload}
	if _, err := buffers.WriteTo(conn); err != nil {
		return nil, fmt.Errorf("write diagnostic kerberos tcp frame: %w", err)
	}
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, fmt.Errorf("read diagnostic kerberos tcp header: %w", err)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > diagnosticKDCMax {
		return nil, fmt.Errorf("invalid diagnostic kerberos tcp frame length %d", size)
	}
	reply := make([]byte, size)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("read diagnostic kerberos tcp reply: %w", err)
	}
	return reply, nil
}

func diagnosticKDCUDP(conn net.Conn, payload []byte) ([]byte, error) {
	n, err := conn.Write(payload)
	if err != nil {
		return nil, fmt.Errorf("write diagnostic kerberos udp request: %w", err)
	}
	if n != len(payload) {
		return nil, io.ErrShortWrite
	}
	var buffer [diagnosticKDCUDPMaxBytes]byte // Match the native client's datagram buffer.
	n, err = conn.Read(buffer[:])
	if err != nil {
		return nil, fmt.Errorf("read diagnostic kerberos udp reply: %w", err)
	}
	if n == 0 {
		return nil, errors.New("empty diagnostic kerberos udp reply")
	}
	return bytes.Clone(buffer[:n]), nil
}
