package kdcforward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
)

const (
	// DialTimeout bounds each wire exchange, including the dial.
	DialTimeout = 2 * time.Second
	// RequestTimeout caps the candidate race.
	RequestTimeout = 5 * time.Second
)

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

// Race returns the first accepted reply and joins canceled workers. Auto
// transport retries UDP transport failures (and RESPONSE_TOO_BIG) over TCP.
func Race(ctx context.Context, payload []byte, candidates []string, realm, transport string, options Options) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	jobs := make(chan string, len(candidates))
	for _, candidate := range candidates {
		jobs <- candidate
	}
	close(jobs)
	results := make(chan outcome)
	for range min(len(candidates), 4) {
		workers.Go(func() {
			for candidate := range jobs {
				if ctx.Err() != nil {
					return
				}
				data, err := options.attempt(ctx, payload, candidate, realm, transport)
				select {
				case results <- outcome{data: data, err: err}:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	return selectReply(ctx, results, len(candidates))
}

func selectReply(ctx context.Context, results <-chan outcome, count int) ([]byte, error) {
	var failures []error
	for range count {
		select {
		case <-ctx.Done():
			return nil, ctx.Err() //nolint:wrapcheck // Preserve context identity.
		case outcome := <-results:
			if outcome.err == nil && len(outcome.data) > 0 {
				return outcome.data, nil
			}
			if outcome.err != nil {
				failures = append(failures, outcome.err)
			}
		}
	}
	if len(failures) == 0 {
		return nil, errors.New("no KDC response")
	}
	return nil, errors.Join(failures...)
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
		return nil, err //nolint:wrapcheck // Preserve context identity.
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
			return nil, deadlineErr //nolint:wrapcheck // Preserve the socket error for classification.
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
		return nil, err //nolint:wrapcheck // Preserve the socket error for classification.
	}
	if n != len(payload) {
		return nil, io.ErrShortWrite
	}
	buffer := make([]byte, 65535)
	n, err = conn.Read(buffer)
	return buffer[:n], err //nolint:wrapcheck // Preserve partial data and the socket error.
}
