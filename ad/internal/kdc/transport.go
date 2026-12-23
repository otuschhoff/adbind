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
	"time"

	transportconn "github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/observe"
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
		return "", "", errors.New("empty kerberos payload")
	}
	var asReq messages.ASReq
	if err := asReq.Unmarshal(payload); err == nil {
		if realm := strings.ToUpper(strings.TrimSpace(asReq.ReqBody.Realm)); realm != "" {
			return realm, "AS-REQ", nil
		}
	}
	var tgsReq messages.TGSReq
	if err := tgsReq.Unmarshal(payload); err == nil {
		if realm := strings.ToUpper(strings.TrimSpace(tgsReq.ReqBody.Realm)); realm != "" {
			return realm, "TGS-REQ", nil
		}
	}
	return "", "", errors.New("unsupported kerberos request type or missing realm")
}

// ReadFrame reads one length-prefixed Kerberos TCP payload, bounded by MaxFrame.
func ReadFrame(reader io.Reader) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("kerberos tcp frame reader is nil")
	}
	var header [4]byte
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

const (
	tcpFrameLengthBytes = 4
	maxUDPPacketBytes   = 65535
	maxRaceWorkers      = 4
	maxProxyOverhead    = 4096

	transportTCP  = "tcp"
	transportUDP  = "udp"
	transportAuto = "auto"
)

//nolint:gochecknoglobals // Shared 64 KiB UDP receive buffer pool avoids pinning 64 KiB backing arrays per reply.
var udpRecvPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxUDPPacketBytes)
		return &buf
	},
}

// WriteFrame writes one bounded Kerberos TCP frame in a single write.
func WriteFrame(writer io.Writer, payload []byte) error {
	if writer == nil {
		return errors.New("kerberos tcp frame writer is nil")
	}
	size := len(payload)
	if size == 0 {
		return errors.New("empty kerberos payload")
	}
	if size > MaxFrame {
		return errors.New("kerberos tcp frame exceeds maximum length")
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
	data, _, err := forward(ctx, payload, candidate, transport, options)
	return data, err
}

func forward(ctx context.Context, payload []byte, candidate, transport string, options Options) ([]byte, transportconn.Peer, error) {
	var peer transportconn.Peer
	data, err := forwardPeer(ctx, payload, candidate, transport, options, &peer)
	return data, peer, err
}

func forwardPeer(ctx context.Context, payload []byte, candidate, transport string, options Options, peer *transportconn.Peer) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("KDC exchange requires context")
	}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start KDC exchange: %w", err)
	}
	request := "request"
	if options.Hooks.Trace != nil {
		if _, kind, err := ExtractRealm(payload); err == nil {
			request = kind
		}
	}
	ctx, finish := options.Hooks.StartAttempt(ctx, observe.ExchangeTrace,
		observe.ExchangeEvent{Protocol: "kerberos", Request: request, Server: candidate, Transport: transport})
	var data []byte
	var err error
	defer func() { finish(peer.Address, err == nil && len(data) > 0, ObserveError(err)) }()
	data, err = exchange(ctx, payload, candidate, transport, options, peer)
	return data, err
}

func exchange(ctx context.Context, payload []byte, candidate, transport string, options Options, peer *transportconn.Peer) ([]byte, error) {
	dial := options.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: DialTimeout}).DialContext
	}
	dial = transportconn.CapturePeer(dial, peer)
	conn, err := dial(ctx, transport, candidate)
	if err != nil {
		return nil, err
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
	defer func() {
		clear(buffer[:n])
		udpRecvPool.Put(bufPtr)
	}()
	n, err = conn.Read(buffer)
	reply := bytes.Clone(buffer[:n])
	if err != nil {
		return reply, fmt.Errorf("read KDC UDP response: %w", err)
	}
	return reply, nil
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
	race := candidateRace{payload: payload, realm: realm, request: reqType, transport: transport, options: options}
	var response []byte
	response, err = race.run(ctx, candidates)
	return response, realm, reqType, err
}

type candidateRace struct {
	payload   []byte
	realm     string
	request   string
	transport string
	options   Options
}

type candidateResult struct {
	data    []byte
	err     error
	event   observe.ExchangeEvent
	started time.Time
}

func (r candidateRace) run(ctx context.Context, candidates []string) ([]byte, error) {
	if len(candidates) == 0 {
		return nil, errors.New("no KDC response")
	}
	ctx, cancel := context.WithTimeout(ctx, operationbudget.Timeout(ctx, RequestTimeout))
	results := make(chan candidateResult)
	jobs := make(chan string, len(candidates))
	for _, candidate := range candidates {
		jobs <- candidate
	}
	close(jobs)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	for range min(len(candidates), maxRaceWorkers) {
		workers.Go(func() { r.work(ctx, jobs, results) })
	}
	return r.selectReply(ctx, results, len(candidates))
}

func (r candidateRace) work(ctx context.Context, jobs <-chan string, results chan<- candidateResult) {
	for candidate := range jobs {
		if ctx.Err() != nil {
			return
		}
		result := r.attempt(ctx, candidate)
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
		event:   observe.ExchangeEvent{Protocol: "kerberos", Request: r.request, Server: candidate},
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
		complete, admitted = r.options.BeginAttempt(strings.ToLower(r.realm), candidate)
	}
	if !admitted {
		complete = nil
		result.err = fmt.Errorf("KDC %s in backoff: %w", candidate, &net.DNSError{Err: "unavailable", IsTemporary: true})
		return result
	}
	data, peer, err := r.forward(ctx, candidate)
	classified := r.classify(data, err)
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
		result.event.Reason = ReplyReason(data)
	}
	return result
}

func (r candidateRace) forward(ctx context.Context, candidate string) ([]byte, transportconn.Peer, error) {
	if r.transport != transportAuto {
		return forward(ctx, r.payload, candidate, r.transport, r.options)
	}
	data, peer, err := forward(ctx, r.payload, candidate, transportUDP, r.options)
	var reply messages.KRBError
	tooBig := err == nil && reply.Unmarshal(data) == nil && reply.ErrorCode == errorcode.KRB_ERR_RESPONSE_TOO_BIG
	if (err != nil || tooBig) && ctx.Err() == nil {
		return forward(ctx, r.payload, candidate, transportTCP, r.options)
	}
	return data, peer, err
}

type candidateClassification struct {
	feedback error
	outcome  error
}

func (r candidateRace) classify(data []byte, err error) candidateClassification {
	if err != nil {
		return candidateClassification{feedback: err, outcome: err}
	}
	var protocolError messages.KRBError
	if protocolError.Unmarshal(data) == nil && r.options.Classify != nil {
		feedback, retry := r.options.Classify(protocolError)
		if retry {
			return candidateClassification{feedback: feedback, outcome: protocolError}
		}
		return candidateClassification{feedback: feedback}
	}
	return candidateClassification{}
}

func (r candidateRace) selectReply(ctx context.Context, results <-chan candidateResult, count int) ([]byte, error) {
	var failures []error
	for range count {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for KDC reply: %w", ctx.Err())
		case result := <-results:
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
		failures = append(failures, errors.New("no KDC response"))
	}
	return nil, errors.Join(failures...)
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
	encoded, err := io.ReadAll(io.LimitReader(request.Body, MaxFrame+maxProxyOverhead+1))
	if err != nil {
		return nil, fmt.Errorf("read KDC proxy request body: %w", err)
	}
	if len(encoded) > MaxFrame+maxProxyOverhead {
		return nil, errors.New("oversized KDC proxy message")
	}
	var message types.KDCProxyMessage
	if decodeErr := message.Unmarshal(encoded); decodeErr != nil {
		return nil, fmt.Errorf("decode KDC proxy message: %w", decodeErr)
	}
	payload, err := message.KerberosMessage()
	if err != nil {
		return nil, fmt.Errorf("extract KDC proxy payload: %w", err)
	}
	realm, requestType, err := ExtractRealm(payload)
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
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/kerberos"}}, Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
}
