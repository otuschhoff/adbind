package kdcforward

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

const (
	// DialTimeout bounds each wire exchange, including the dial.
	DialTimeout = 2 * time.Second
	// RequestTimeout caps the candidate race.
	RequestTimeout = 5 * time.Second
	// HedgeDelay staggers secondary KDC candidates while the primary attempt is still in flight.
	HedgeDelay = 25 * time.Millisecond

	maxConcurrentAttempts = 4
	maxUDPPacketBytes     = 65535

	transportTCP  = "tcp"
	transportUDP  = "udp"
	transportAuto = "auto"
)

//nolint:gochecknoglobals // Concurrent-safe 64 KiB UDP receive buffer pool shared across KDC exchanges.
var udpBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxUDPPacketBytes)
		return &buf
	},
}

// Options supplies the daemon's guarded dialer and route health policy.
type Options struct {
	DialContext  func(context.Context, string, string) (net.Conn, error)
	BeginAttempt func(realm, address string) (func(error), bool)
	Classify     func(error) (feedback error, retry bool)
}

type outcome struct {
	data []byte
	err  error
}

// Race returns the first accepted reply and joins canceled workers. Secondary
// KDC candidates are launched immediately on failure or staggered by HedgeDelay
// up to four concurrent attempts. Auto transport retries UDP transport failures
// (and RESPONSE_TOO_BIG) over TCP.
func Race(ctx context.Context, payload []byte, candidates []string, realm, transport string, options Options) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("KDC race requires context")
	}
	if len(candidates) == 0 {
		return nil, errNoKDCResponse
	}
	lowerRealm := strings.ToLower(realm)
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	if len(candidates) == 1 {
		defer cancel()
		return raceSingle(ctx, payload, candidates[0], lowerRealm, transport, options)
	}
	var workers sync.WaitGroup
	// LIFO defer order is required: cancel losing workers before joining them.
	defer workers.Wait()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for KDC reply: %w", err)
	}
	results := make(chan outcome, min(len(candidates), maxConcurrentAttempts))
	return coordinateRace(ctx, payload, candidates, lowerRealm, transport, options, &workers, results)
}

func raceSingle(ctx context.Context, payload []byte, candidate, lowerRealm, transport string, options Options) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for KDC reply: %w", err)
	}
	res := options.safeAttempt(ctx, payload, candidate, lowerRealm, transport)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for KDC reply: %w", err)
	}
	if res.err == nil && len(res.data) > 0 {
		return res.data, nil
	}
	if res.err != nil {
		return nil, res.err
	}
	return nil, errNoKDCResponse
}

type raceState struct {
	ctx        context.Context
	payload    []byte
	candidates []string
	lowerRealm string
	transport  string
	options    Options
	workers    *sync.WaitGroup
	results    chan outcome
	nextIdx    int
	inFlight   int
	failures   []error
}

func (r *raceState) launch() bool {
	if r.nextIdx >= len(r.candidates) || r.inFlight >= maxConcurrentAttempts || r.ctx.Err() != nil {
		return false
	}
	candidate := r.candidates[r.nextIdx]
	r.nextIdx++
	r.inFlight++
	r.workers.Go(func() {
		res := r.options.safeAttempt(r.ctx, r.payload, candidate, r.lowerRealm, r.transport)
		select {
		case r.results <- res:
		case <-r.ctx.Done():
		}
	})
	return true
}

func (r *raceState) handleResult(res outcome) ([]byte, bool) {
	r.inFlight--
	if r.ctx.Err() == nil && res.err == nil && len(res.data) > 0 {
		return res.data, true
	}
	if res.err != nil {
		r.failures = append(r.failures, res.err)
		r.launch()
	}
	return nil, false
}

func coordinateRace(
	ctx context.Context,
	payload []byte,
	candidates []string,
	lowerRealm, transport string,
	options Options,
	workers *sync.WaitGroup,
	results chan outcome,
) ([]byte, error) {
	state := raceState{
		ctx:        ctx,
		payload:    payload,
		candidates: candidates,
		lowerRealm: lowerRealm,
		transport:  transport,
		options:    options,
		workers:    workers,
		results:    results,
	}
	hedge := time.NewTimer(HedgeDelay)
	hedge.Stop()
	defer hedge.Stop()
	state.launch()

	for state.inFlight > 0 || state.nextIdx < len(candidates) {
		if state.inFlight == 0 && !state.launch() {
			break
		}
		var hedgeCh <-chan time.Time
		if state.nextIdx < len(candidates) && state.inFlight < maxConcurrentAttempts {
			hedge.Reset(HedgeDelay)
			hedgeCh = hedge.C
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for KDC reply: %w", ctx.Err())
		case <-hedgeCh:
			state.launch()
		case res := <-results:
			hedge.Stop()
			if data, ok := state.handleResult(res); ok {
				return data, nil
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for KDC reply: %w", err)
	}
	if len(state.failures) == 0 {
		return nil, errNoKDCResponse
	}
	return nil, errors.Join(state.failures...)
}

func (options Options) safeAttempt(ctx context.Context, payload []byte, candidate, lowerRealm, transport string) outcome {
	var out outcome
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				out = outcome{err: fmt.Errorf("kdc forward attempt panicked: %v", recovered)}
			}
		}()
		data, err := options.attempt(ctx, payload, candidate, lowerRealm, transport)
		out = outcome{data: data, err: err}
	}()
	return out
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

func (options Options) attempt(ctx context.Context, payload []byte, candidate, lowerRealm, transport string) ([]byte, error) {
	var complete func(error)
	if options.BeginAttempt != nil {
		var admitted bool
		complete, admitted = options.BeginAttempt(lowerRealm, candidate)
		if !admitted {
			return nil, fmt.Errorf("KDC %s in backoff: %w", candidate, &net.DNSError{Err: "unavailable", IsTemporary: true})
		}
	}
	completed := false
	defer func() {
		if !completed && complete != nil {
			complete(context.Canceled)
		}
	}()
	data, krbErr, err := options.forward(ctx, payload, candidate, transport)
	feedback := err
	// Box KRBError by value into error because gokrb5 defines Error() on the value
	// receiver and callers match errors.AsType[messages.KRBError].
	if err == nil && krbErr != nil && options.Classify != nil {
		protocolError := *krbErr
		var retry bool
		feedback, retry = options.Classify(protocolError)
		if retry {
			err = protocolError
		}
	}
	if ctx.Err() != nil {
		feedback = context.Canceled
	}
	if complete != nil {
		completed = true
		complete(feedback)
	}
	return data, err
}

func (options Options) exchangeDecoded(ctx context.Context, payload []byte, candidate, transport string) ([]byte, *messages.KRBError, error) {
	data, err := options.exchange(ctx, payload, candidate, transport)
	if err != nil {
		return data, nil, err
	}
	return data, parseKRBError(data), nil
}

func (options Options) forward(ctx context.Context, payload []byte, candidate, transport string) ([]byte, *messages.KRBError, error) {
	if transport != transportAuto {
		return options.exchangeDecoded(ctx, payload, candidate, transport)
	}
	// Payloads larger than a UDP datagram cannot fit over UDP; send directly over TCP.
	if len(payload) > maxUDPPacketBytes {
		return options.exchangeDecoded(ctx, payload, candidate, transportTCP)
	}
	data, krbErr, err := options.exchangeDecoded(ctx, payload, candidate, transportUDP)
	tooBig := krbErr != nil && krbErr.ErrorCode == errorcode.KRB_ERR_RESPONSE_TOO_BIG
	if (err != nil || tooBig) && ctx.Err() == nil {
		return options.exchangeDecoded(ctx, payload, candidate, transportTCP)
	}
	return data, krbErr, err
}

func validateTransportBounds(transport string, payload []byte) error {
	switch transport {
	case transportTCP:
		if len(payload) > MaxFrame {
			return errTCPFrameTooLarge
		}
		return nil
	case transportUDP:
		if len(payload) > maxUDPPacketBytes {
			return errors.New("kerberos udp payload exceeds maximum datagram size")
		}
		return nil
	default:
		return fmt.Errorf("unsupported KDC transport %q", transport)
	}
}

func (options Options) exchange(ctx context.Context, payload []byte, candidate, transport string) ([]byte, error) {
	if err := validateTransportBounds(transport, payload); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start KDC exchange: %w", err)
	}
	dial := options.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: DialTimeout}).DialContext
	}
	conn, err := dial(ctx, transport, candidate)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("KDC dialer returned nil connection")
	}
	defer func() { _ = conn.Close() }() // Cancellation may already have closed it.
	stop := netutil.CloseOnCancel(ctx, conn)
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
	if len(payload) == 0 {
		return nil, errEmptyPayload
	}
	n, err := conn.Write(payload)
	if err != nil {
		return nil, fmt.Errorf("write KDC UDP payload: %w", err)
	}
	if n != len(payload) {
		return nil, io.ErrShortWrite
	}
	bufPtr, ok := udpBufferPool.Get().(*[]byte)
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
		udpBufferPool.Put(bufPtr)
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
