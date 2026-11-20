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
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

const (
	DialTimeout    = 2 * time.Second
	RequestTimeout = 5 * time.Second
	MaxFrame       = 1 << 20
)

type Options struct {
	DialContext  func(context.Context, string, string) (net.Conn, error)
	BeginAttempt func(realm, address string) (func(error), bool)
	Classify     func(error) (feedback error, retry bool)
	Hooks        observe.Hooks
}

func ExtractRealm(payload []byte) (string, string, error) {
	if len(payload) == 0 {
		return "", "", fmt.Errorf("empty kerberos payload")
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
	return "", "", fmt.Errorf("unsupported kerberos request type or missing realm")
}

func ReadFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > MaxFrame {
		return nil, fmt.Errorf("invalid kerberos tcp frame length")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func WriteFrame(writer io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > MaxFrame {
		return fmt.Errorf("empty kerberos payload")
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	n, err := writer.Write(frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	return err
}

func Forward(ctx context.Context, payload []byte, candidate, transport string, options Options) ([]byte, error) {
	data, _, err := forward(ctx, payload, candidate, transport, options)
	return data, err
}

func forward(ctx context.Context, payload []byte, candidate, transport string, options Options) (data []byte, peer transportconn.Peer, resultErr error) {
	data, resultErr = forwardPeer(ctx, payload, candidate, transport, options, &peer)
	return data, peer, resultErr
}

func forwardPeer(ctx context.Context, payload []byte, candidate, transport string, options Options, peer *transportconn.Peer) (data []byte, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request := "request"
	if options.Hooks.Trace != nil {
		if _, kind, err := ExtractRealm(payload); err == nil {
			request = kind
		}
	}
	ctx, finish := options.Hooks.StartAttempt(ctx, observe.ExchangeTrace,
		observe.ExchangeEvent{Protocol: "kerberos", Request: request, Server: candidate, Transport: transport})
	defer func() { finish(peer.Address, resultErr == nil && len(data) > 0, resultErr) }()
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
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if transport == "tcp" {
		if err := WriteFrame(conn, payload); err != nil {
			return nil, err
		}
		return ReadFrame(conn)
	}
	n, err := conn.Write(payload)
	if err != nil {
		return nil, err
	}
	if n != len(payload) {
		return nil, io.ErrShortWrite
	}
	buffer := make([]byte, 65535)
	n, err = conn.Read(buffer)
	return buffer[:n], err
}

func Race(ctx context.Context, payload []byte, candidates []string, realm, reqType, transport string, options Options) (response []byte, responseRealm, responseType string, resultErr error) {
	ctx, observed := options.Hooks.StartOperation(ctx, "kerberos_race")
	defer func() { observed(resultErr) }()
	ctx, cancel := context.WithTimeout(ctx, operationbudget.Timeout(ctx, RequestTimeout))
	defer cancel()
	type result struct {
		data    []byte
		err     error
		event   observe.ExchangeEvent
		started time.Time
	}
	results := make(chan result)
	jobs := make(chan string, len(candidates))
	for _, candidate := range candidates {
		jobs <- candidate
	}
	close(jobs)
	var workers sync.WaitGroup
	count := min(len(candidates), 4)
	for range count {
		workers.Go(func() {
			for candidate := range jobs {
				if ctx.Err() != nil {
					return
				}
				var complete func(error)
				admitted := true
				if options.BeginAttempt != nil {
					complete, admitted = options.BeginAttempt(strings.ToLower(realm), candidate)
				}
				var data []byte
				var err error
				var peer transportconn.Peer
				started := time.Now()
				if admitted {
					if transport == "auto" {
						data, peer, err = forward(ctx, payload, candidate, "udp", options)
						var reply messages.KRBError
						tooBig := err == nil && reply.Unmarshal(data) == nil && reply.ErrorCode == errorcode.KRB_ERR_RESPONSE_TOO_BIG
						if (err != nil || tooBig) && ctx.Err() == nil {
							data, peer, err = forward(ctx, payload, candidate, "tcp", options)
						}
					} else {
						data, peer, err = forward(ctx, payload, candidate, transport, options)
					}
					feedback := err
					var protocolError messages.KRBError
					if err == nil && protocolError.Unmarshal(data) == nil {
						feedback = nil
						if options.Classify != nil {
							var retry bool
							feedback, retry = options.Classify(protocolError)
							if retry {
								err = protocolError
							}
						}
					}
					if ctx.Err() != nil {
						feedback = context.Canceled
					}
					if complete != nil {
						complete(feedback)
					}
				} else {
					err = fmt.Errorf("KDC %s in backoff: %w", candidate, &net.DNSError{Err: "unavailable", IsTemporary: true})
				}
				select {
				case results <- result{
					data: data, err: err, started: started,
					event: observe.ExchangeEvent{
						Protocol: "kerberos", Request: reqType, Server: candidate,
						Address: peer.Address, Transport: peer.Transport,
					},
				}:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	defer workers.Wait()
	defer cancel()
	var failures []error
	for range candidates {
		select {
		case <-ctx.Done():
			return nil, realm, reqType, ctx.Err()
		case result := <-results:
			if result.err == nil && len(result.data) > 0 {
				options.Hooks.Exchanged(ctx, result.event, result.started, nil)
				return result.data, realm, reqType, nil
			}
			if result.err != nil {
				failures = append(failures, result.err)
			}
		}
	}
	if len(failures) == 0 {
		failures = append(failures, fmt.Errorf("no KDC response"))
	}
	return nil, realm, reqType, errors.Join(failures...)
}

func ProxyRoundTrip(ctx context.Context, request *http.Request, provider func(context.Context, string) ([]string, error), options Options) (*http.Response, error) {
	defer func() { _ = request.Body.Close() }() // The request reader is owned here.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	encoded, err := io.ReadAll(io.LimitReader(request.Body, MaxFrame+4097))
	if err != nil {
		return nil, err
	}
	if len(encoded) > MaxFrame+4096 {
		return nil, fmt.Errorf("oversized KDC proxy message")
	}
	var message types.KDCProxyMessage
	if err := message.Unmarshal(encoded); err != nil {
		return nil, err
	}
	payload, err := message.KerberosMessage()
	if err != nil {
		return nil, err
	}
	realm, requestType, err := ExtractRealm(payload)
	if err != nil {
		return nil, err
	}
	candidates, err := provider(ctx, realm)
	if err != nil {
		return nil, err
	}
	response, _, _, err := Race(ctx, payload, candidates, realm, requestType, "auto", options)
	if err != nil {
		return nil, err
	}
	reply, err := types.NewKDCProxyMessage(response, realm, 0)
	if err != nil {
		return nil, err
	}
	body, err := reply.Marshal()
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/kerberos"}}, Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
}
