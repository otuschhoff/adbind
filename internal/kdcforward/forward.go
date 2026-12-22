package kdcforward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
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
		return nil, errors.New("no KDC response")
	}
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for KDC reply: %w", err)
	}
	results := make(chan outcome, len(candidates))
	return coordinateRace(ctx, payload, candidates, realm, transport, options, &workers, results)
}

type raceState struct {
	ctx        context.Context
	payload    []byte
	candidates []string
	realm      string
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
		r.results <- r.options.safeAttempt(r.ctx, r.payload, candidate, r.realm, r.transport)
	})
	return true
}

func (r *raceState) handleResult(res outcome) ([]byte, bool) {
	r.inFlight--
	if res.err == nil && len(res.data) > 0 {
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
	realm, transport string,
	options Options,
	workers *sync.WaitGroup,
	results chan outcome,
) ([]byte, error) {
	state := raceState{
		ctx:        ctx,
		payload:    payload,
		candidates: candidates,
		realm:      realm,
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
	if len(state.failures) == 0 {
		return nil, errors.New("no KDC response")
	}
	return nil, errors.Join(state.failures...)
}

func (options Options) safeAttempt(ctx context.Context, payload []byte, candidate, realm, transport string) outcome {
	var out outcome
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				out = outcome{err: fmt.Errorf("kdc forward attempt panicked: %v", recovered)}
			}
		}()
		data, err := options.attempt(ctx, payload, candidate, realm, transport)
		out = outcome{data: data, err: err}
	}()
	return out
}

func (options Options) attempt(ctx context.Context, payload []byte, candidate, realm, transport string) ([]byte, error) {
	var complete func(error)
	if options.BeginAttempt != nil {
		var admitted bool
		complete, admitted = options.BeginAttempt(strings.ToLower(realm), candidate)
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
	data, err := options.forward(ctx, payload, candidate, transport)
	feedback := err
	var protocolError messages.KRBError
	if err == nil && options.Classify != nil && protocolError.Unmarshal(data) == nil {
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

func (options Options) forward(ctx context.Context, payload []byte, candidate, transport string) ([]byte, error) {
	if transport != "auto" {
		return options.exchange(ctx, payload, candidate, transport)
	}
	data, err := options.exchange(ctx, payload, candidate, "udp")
	var reply messages.KRBError
	tooBig := err == nil && reply.Unmarshal(data) == nil && reply.ErrorCode == errorcode.KRB_ERR_RESPONSE_TOO_BIG
	if (err != nil || tooBig) && ctx.Err() == nil {
		return options.exchange(ctx, payload, candidate, "tcp")
	}
	return data, err
}

func (options Options) exchange(ctx context.Context, payload []byte, candidate, transport string) ([]byte, error) {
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
	defer func() { _ = conn.Close() }() // Cancellation may already have closed it.
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
			return nil, fmt.Errorf("set KDC socket deadline: %w", deadlineErr)
		}
	}
	if transport == "tcp" {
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
	bufPtr, _ := udpBufferPool.Get().(*[]byte)
	if bufPtr == nil || len(*bufPtr) < maxUDPPacketBytes {
		fresh := make([]byte, maxUDPPacketBytes)
		bufPtr = &fresh
	}
	buffer := *bufPtr
	readN := 0
	defer func() {
		clear(buffer[:readN])
		udpBufferPool.Put(bufPtr)
	}()
	readN, err = conn.Read(buffer)
	reply := slices.Clone(buffer[:readN])
	if err != nil {
		return reply, fmt.Errorf("read KDC UDP response: %w", err)
	}
	return reply, nil
}
