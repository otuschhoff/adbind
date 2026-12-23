// Package kdc implements bounded, operation-owned Kerberos wire transport.
package kdc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	transportconn "github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/iana/asnapptag"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	// DialTimeout bounds a single wire exchange, including the dial.
	DialTimeout = 2 * time.Second
	// RequestTimeout caps the candidate race.
	RequestTimeout = 5 * time.Second
	// MaxFrame limits the Kerberos TCP payload, excluding its length prefix.
	MaxFrame = 1 << 20

	tcpFrameLengthBytes = 4
	maxUDPPacketBytes   = 65535
	maxRaceWorkers      = 4
	maxProxyOverhead    = 4096

	// DER/BER constructed APPLICATION identifier octets (X.690 §8.1.2: class 0x40 |
	// constructed 0x20 | tag < 31). Checking the outer tag byte before calling
	// gokrb5 Unmarshal avoids encoding/asn1 reflection and wrapper-error heap
	// allocations on non-matching messages (for example AS-REP/TGS-REP replies).
	asnAppConstructed = 0x60
	asnAppTagASReq    = asnAppConstructed | asnapptag.ASREQ
	asnAppTagTGSReq   = asnAppConstructed | asnapptag.TGSREQ
	asnAppTagKRBError = asnAppConstructed | asnapptag.KRBError

	reqTypeAS           = "AS-REQ"
	reqTypeTGS          = "TGS-REQ"
	defaultRequestLabel = "request"
	transportTCP        = "tcp"
	transportUDP        = "udp"
	transportAuto       = "auto"
	protocolKerberos    = "kerberos"
	contentTypeKerberos = "application/kerberos"
)

var (
	errEmptyPayload     = errors.New("empty kerberos payload")
	errTCPFrameTooLarge = errors.New("kerberos tcp frame exceeds maximum length")
	errNoKDCResponse    = errors.New("no KDC response")
)

// Options supplies optional dialing, health feedback, and observation hooks.
type Options struct {
	DialContext  func(context.Context, string, string) (net.Conn, error)
	BeginAttempt func(realm, address string) (func(error), bool)
	Classify     func(error) (feedback error, retry bool)
	Hooks        observe.Hooks
}

// ExtractRealm identifies an AS or TGS request and normalizes its realm.
func ExtractRealm(payload []byte) (string, string, error) {
	if len(payload) == 0 {
		return "", "", errEmptyPayload
	}
	switch payload[0] {
	case asnAppTagASReq:
		var asReq messages.ASReq
		if asReq.Unmarshal(payload) == nil {
			if realm := strings.ToUpper(strings.TrimSpace(asReq.ReqBody.Realm)); realm != "" {
				return realm, reqTypeAS, nil
			}
		}
	case asnAppTagTGSReq:
		var tgsReq messages.TGSReq
		if tgsReq.Unmarshal(payload) == nil {
			if realm := strings.ToUpper(strings.TrimSpace(tgsReq.ReqBody.Realm)); realm != "" {
				return realm, reqTypeTGS, nil
			}
		}
	}
	return "", "", errors.New("unsupported kerberos request type or missing realm")
}

// ReadFrame reads one length-prefixed Kerberos TCP payload, bounded by MaxFrame.
func ReadFrame(reader io.Reader) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("kerberos tcp frame reader is nil")
	}
	var header [tcpFrameLengthBytes]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, fmt.Errorf("read kerberos tcp frame header: %w", err)
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > MaxFrame {
		return nil, errors.New("invalid kerberos tcp frame length")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, fmt.Errorf("read kerberos tcp frame body: %w", err)
	}
	return payload, nil
}

//nolint:gochecknoglobals // Shared 64 KiB UDP receive buffer pool avoids pinning 64 KiB backing arrays per reply.
var udpRecvPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxUDPPacketBytes)
		return &buf
	},
}

// WriteFrame writes one bounded Kerberos TCP frame. For *net.TCPConn it uses
// vectored I/O (net.Buffers) to avoid allocating and copying large frames.
func WriteFrame(writer io.Writer, payload []byte) error {
	if writer == nil {
		return errors.New("kerberos tcp frame writer is nil")
	}
	size := len(payload)
	if size == 0 {
		return errEmptyPayload
	}
	if size > MaxFrame {
		return errTCPFrameTooLarge
	}
	if tcp, ok := writer.(*net.TCPConn); ok {
		if tcp == nil {
			return errors.New("kerberos tcp frame writer is nil")
		}
		var header [tcpFrameLengthBytes]byte
		binary.BigEndian.PutUint32(header[:], uint32(size))
		bufs := net.Buffers{header[:], payload}
		total := int64(tcpFrameLengthBytes + size)
		written, err := bufs.WriteTo(tcp)
		if err == nil && written != total {
			return io.ErrShortWrite
		}
		return err //nolint:wrapcheck // Preserve socket error for caller classification.
	}
	frame := make([]byte, tcpFrameLengthBytes+size)
	binary.BigEndian.PutUint32(frame[:tcpFrameLengthBytes], uint32(size))
	copy(frame[tcpFrameLengthBytes:], payload)
	n, err := writer.Write(frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	return err
}

// Forward exchanges one request with a candidate over the specified transport.
func Forward(ctx context.Context, payload []byte, candidate, transport string, options Options) ([]byte, error) {
	data, _, err := forward(ctx, payload, candidate, transport, "", options)
	return data, err
}

func forward(ctx context.Context, payload []byte, candidate, transport, reqType string, options Options) ([]byte, transportconn.Peer, error) {
	if ctx == nil {
		return nil, transportconn.Peer{}, errors.New("KDC exchange requires context")
	}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, transportconn.Peer{}, fmt.Errorf("start KDC exchange: %w", err)
	}
	request := reqType
	if request == "" {
		request = defaultRequestLabel
		if options.Hooks.Trace != nil {
			if _, kind, err := ExtractRealm(payload); err == nil {
				request = kind
			}
		}
	}
	var peer transportconn.Peer
	ctx, finish := options.Hooks.StartAttempt(ctx, observe.ExchangeTrace,
		observe.ExchangeEvent{Protocol: protocolKerberos, Request: request, Server: candidate, Transport: transport})
	var data []byte
	var err error
	defer func() { finish(peer.Address, err == nil && len(data) > 0, ObserveError(err)) }()
	data, err = exchange(ctx, payload, candidate, transport, options, &peer)
	return data, peer, err
}

func validateExchangeInput(transport string, payload []byte) error {
	switch transport {
	case transportTCP:
		if len(payload) == 0 {
			return errEmptyPayload
		}
		if len(payload) > MaxFrame {
			return errTCPFrameTooLarge
		}
		return nil
	case transportUDP:
		if len(payload) == 0 {
			return errEmptyPayload
		}
		if len(payload) > maxUDPPacketBytes {
			return errors.New("kerberos udp payload exceeds maximum datagram size")
		}
		return nil
	default:
		return fmt.Errorf("unsupported KDC transport %q", transport)
	}
}

func exchange(ctx context.Context, payload []byte, candidate, transport string, options Options, peer *transportconn.Peer) ([]byte, error) {
	if err := validateExchangeInput(transport, payload); err != nil {
		return nil, err
	}
	dial := options.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: DialTimeout}).DialContext
	}
	conn, err := transportconn.CapturePeer(dial, peer)(ctx, transport, candidate)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("KDC dialer returned nil connection")
	}
	defer func() { _ = conn.Close() }() // Cancellation may already have closed it.
	stop := transportconn.CloseOnCancel(ctx, conn)
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
			return nil, fmt.Errorf("set KDC socket deadline: %w", deadlineErr)
		}
	}
	if transport == transportTCP {
		if writeErr := WriteFrame(conn, payload); writeErr != nil {
			return nil, writeErr
		}
		return ReadFrame(conn)
	}
	return exchangeUDP(conn, payload)
}

func exchangeUDP(conn net.Conn, payload []byte) ([]byte, error) {
	n, err := conn.Write(payload)
	if err != nil {
		return nil, fmt.Errorf("write KDC UDP payload: %w", err)
	}
	if n != len(payload) {
		return nil, io.ErrShortWrite
	}
	bufPtr, ok := udpRecvPool.Get().(*[]byte)
	if !ok || bufPtr == nil || len(*bufPtr) < maxUDPPacketBytes {
		fresh := make([]byte, maxUDPPacketBytes)
		bufPtr = &fresh
	}
	buffer := *bufPtr
	readN := 0
	defer func() {
		if readN > 0 {
			clear(buffer[:min(readN, len(buffer))])
		}
		udpRecvPool.Put(bufPtr)
	}()
	readN, err = conn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("read KDC UDP response: %w", err)
	}
	if readN <= 0 || readN > len(buffer) {
		return nil, errors.New("invalid KDC UDP response length")
	}
	return bytes.Clone(buffer[:readN]), nil
}

// Race returns the first nonempty reply accepted by the classifier and joins
// the losing workers before returning. Auto transport tries UDP before TCP.
func Race(ctx context.Context, payload []byte, candidates []string, realm, reqType, transport string, options Options) ([]byte, string, string, error) {
	if ctx == nil {
		return nil, realm, reqType, errors.New("KDC race requires context")
	}
	ctx, observed := options.Hooks.StartOperation(ctx, "kerberos_race")
	var err error
	defer func() { observed(ObserveError(err)) }()
	race := candidateRace{
		payload:    payload,
		lowerRealm: strings.ToLower(realm),
		request:    reqType,
		transport:  transport,
		options:    options,
	}
	var response []byte
	response, err = race.run(ctx, candidates)
	return response, realm, reqType, err
}

type candidateRace struct {
	payload    []byte
	lowerRealm string
	request    string
	transport  string
	options    Options
}

type candidateResult struct {
	data    []byte
	err     error
	event   observe.ExchangeEvent
	started time.Time
}

func (r candidateRace) run(ctx context.Context, candidates []string) ([]byte, error) {
	if len(candidates) == 0 {
		return nil, errNoKDCResponse
	}
	ctx, cancel := context.WithTimeout(ctx, operationbudget.Timeout(ctx, RequestTimeout))
	if len(candidates) == 1 {
		defer cancel()
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("wait for KDC reply: %w", err)
		}
		return r.runSingle(ctx, candidates[0])
	}
	var (
		workers sync.WaitGroup
		next    atomic.Int64
	)
	// LIFO defer order is required: cancel losing workers before joining them.
	defer workers.Wait()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for KDC reply: %w", err)
	}
	workerCount := min(len(candidates), maxRaceWorkers)
	results := make(chan candidateResult, workerCount)
	for range workerCount {
		workers.Go(func() { r.work(ctx, candidates, &next, results) })
	}
	return r.selectReply(ctx, results, len(candidates))
}

func (r candidateRace) runSingle(ctx context.Context, candidate string) ([]byte, error) {
	result := r.attempt(ctx, candidate)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for KDC reply: %w", err)
	}
	if result.err == nil && len(result.data) > 0 {
		r.options.Hooks.Exchanged(ctx, result.event, result.started, nil)
		return result.data, nil
	}
	if result.err != nil {
		return nil, result.err
	}
	return nil, errNoKDCResponse
}

func (r candidateRace) work(ctx context.Context, candidates []string, next *atomic.Int64, results chan<- candidateResult) {
	total := int64(len(candidates))
	for {
		if ctx.Err() != nil {
			return
		}
		idx := next.Add(1) - 1
		if idx < 0 || idx >= total {
			return
		}
		result := r.attempt(ctx, candidates[idx])
		select {
		case results <- result:
		case <-ctx.Done():
			return
		}
	}
}

//nolint:nonamedreturns // Recover candidate attempt panics as errors and finish router attempts.
func (r candidateRace) attempt(ctx context.Context, candidate string) (result candidateResult) {
	result = candidateResult{
		started: time.Now(),
		event:   observe.ExchangeEvent{Protocol: protocolKerberos, Request: r.request, Server: candidate},
	}
	var complete func(error)
	completed := false
	defer func() {
		if recovered := recover(); recovered != nil {
			result.data = nil
			result.err = fmt.Errorf("kdc attempt panicked: %v", recovered)
		}
		if !completed && complete != nil {
			complete(context.Canceled)
		}
	}()
	admitted := true
	if r.options.BeginAttempt != nil {
		complete, admitted = r.options.BeginAttempt(r.lowerRealm, candidate)
	}
	if !admitted {
		complete = nil
		result.err = fmt.Errorf("KDC %s in backoff: %w", candidate, &net.DNSError{Err: "unavailable", IsTemporary: true})
		return result
	}
	data, peer, krbErr, err := r.forward(ctx, candidate)
	classified := r.classify(krbErr, err)
	feedback, outcome := classified.feedback, classified.outcome
	if ctx.Err() != nil {
		feedback = context.Canceled
	}
	if complete != nil {
		completed = true
		complete(feedback)
	}
	result.data, result.err = data, outcome
	result.event.Address, result.event.Transport = peer.Address, peer.Transport
	if outcome == nil {
		result.event.Reason = classified.reason
	}
	return result
}

// parseKRBError heap-allocates a decoded KRBError only when the outer DER/BER
// [APPLICATION 30] tag matches, avoiding ~248-byte struct value copies and
// reflection allocations on normal AS-REP/TGS-REP replies.
func parseKRBError(data []byte) *messages.KRBError {
	if len(data) == 0 || data[0] != asnAppTagKRBError {
		return nil
	}
	reply := new(messages.KRBError)
	if reply.Unmarshal(data) == nil {
		return reply
	}
	return nil
}

func (r candidateRace) forwardDecoded(ctx context.Context, candidate, transport string) ([]byte, transportconn.Peer, *messages.KRBError, error) {
	data, peer, err := forward(ctx, r.payload, candidate, transport, r.request, r.options)
	if err != nil {
		return data, peer, nil, err
	}
	return data, peer, parseKRBError(data), nil
}

func (r candidateRace) forward(ctx context.Context, candidate string) ([]byte, transportconn.Peer, *messages.KRBError, error) {
	if r.transport != transportAuto {
		return r.forwardDecoded(ctx, candidate, r.transport)
	}
	// Payloads larger than a UDP datagram cannot fit over UDP; send directly over TCP.
	if len(r.payload) > maxUDPPacketBytes {
		return r.forwardDecoded(ctx, candidate, transportTCP)
	}
	data, peer, krbErr, err := r.forwardDecoded(ctx, candidate, transportUDP)
	tooBig := krbErr != nil && krbErr.ErrorCode == errorcode.KRB_ERR_RESPONSE_TOO_BIG
	if (err != nil || tooBig) && ctx.Err() == nil {
		return r.forwardDecoded(ctx, candidate, transportTCP)
	}
	return data, peer, krbErr, err
}

type candidateClassification struct {
	feedback error
	outcome  error
	reason   string
}

// classify maps a decoded KRB-ERROR or transport error to router health feedback
// and race retry semantics. KRBError is boxed by value into error because gokrb5
// defines Error() on the value receiver and callers match errors.AsType[messages.KRBError].
func (r candidateRace) classify(krbErr *messages.KRBError, err error) candidateClassification {
	if err != nil {
		return candidateClassification{feedback: err, outcome: err}
	}
	if krbErr == nil {
		return candidateClassification{}
	}
	reason := ErrorReason(krbErr.ErrorCode)
	if r.options.Classify == nil {
		return candidateClassification{reason: reason}
	}
	protocolErr := *krbErr
	feedback, retry := r.options.Classify(protocolErr)
	if retry {
		return candidateClassification{feedback: feedback, outcome: protocolErr, reason: reason}
	}
	return candidateClassification{feedback: feedback, reason: reason}
}

func (r candidateRace) selectReply(ctx context.Context, results <-chan candidateResult, count int) ([]byte, error) {
	var failures []error
	for range count {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for KDC reply: %w", ctx.Err())
		case result := <-results:
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("wait for KDC reply: %w", err)
			}
			if result.err == nil && len(result.data) > 0 {
				r.options.Hooks.Exchanged(ctx, result.event, result.started, nil)
				return result.data, nil
			}
			if result.err != nil {
				failures = append(failures, result.err)
			}
		}
	}
	if len(failures) == 0 {
		return nil, errNoKDCResponse
	}
	return nil, errors.Join(failures...)
}

func decodeProxyRequest(body io.Reader) ([]byte, string, string, error) {
	encoded, err := io.ReadAll(io.LimitReader(body, MaxFrame+maxProxyOverhead+1))
	if err != nil {
		return nil, "", "", fmt.Errorf("read KDC proxy request body: %w", err)
	}
	if len(encoded) > MaxFrame+maxProxyOverhead {
		return nil, "", "", errors.New("oversized KDC proxy message")
	}
	var message types.KDCProxyMessage
	if decodeErr := message.Unmarshal(encoded); decodeErr != nil {
		return nil, "", "", fmt.Errorf("decode KDC proxy message: %w", decodeErr)
	}
	payload, err := message.KerberosMessage()
	if err != nil {
		return nil, "", "", fmt.Errorf("extract KDC proxy payload: %w", err)
	}
	realm, requestType, err := ExtractRealm(payload)
	if err != nil {
		return nil, "", "", err
	}
	if target := strings.TrimSuffix(strings.TrimSpace(message.TargetDomain), "."); target != "" && !strings.EqualFold(target, realm) {
		return nil, "", "", errors.New("KDC proxy target domain does not match Kerberos request realm")
	}
	return payload, realm, requestType, nil
}

// ProxyRoundTrip handles a bounded KDC proxy request and owns its body.
func ProxyRoundTrip(ctx context.Context, request *http.Request, provider func(context.Context, string) ([]string, error), options Options) (*http.Response, error) {
	if request != nil && request.Body != nil {
		defer func() { _ = request.Body.Close() }() // The request reader is owned here.
	}
	if ctx == nil || request == nil || request.Body == nil || provider == nil {
		return nil, errors.New("KDC proxy round trip requires context, request body, and KDC provider")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start KDC proxy round trip: %w", err)
	}
	payload, realm, requestType, err := decodeProxyRequest(request.Body)
	if err != nil {
		return nil, err
	}
	candidates, err := provider(ctx, realm)
	if err != nil {
		return nil, err
	}
	response, _, _, err := Race(ctx, payload, candidates, realm, requestType, transportAuto, options)
	if err != nil {
		return nil, err
	}
	reply, err := types.NewKDCProxyMessage(response, realm, 0)
	if err != nil {
		return nil, fmt.Errorf("build KDC proxy reply: %w", err)
	}
	body, err := reply.Marshal()
	if err != nil {
		return nil, fmt.Errorf("encode KDC proxy reply: %w", err)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{contentTypeKerberos}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    request,
	}, nil
}
