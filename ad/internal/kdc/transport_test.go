package kdc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func closeTest(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Error(err)
	}
}

func TestFrames(t *testing.T) {
	left, right := net.Pipe()
	defer closeTest(t, left)
	defer closeTest(t, right)
	if err := left.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := right.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	payload := bytes.Repeat([]byte{7}, MaxFrame)
	go func() { done <- WriteFrame(left, payload) }()
	got, err := ReadFrame(right)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("frame round trip: bytes=%d error=%v", len(got), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, length := range []uint32{0, MaxFrame + 1, 0x80000001, 0xffffffff} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], length)
		if _, err := ReadFrame(bytes.NewReader(header[:])); err == nil {
			t.Fatalf("accepted frame length %d", length)
		}
	}
	for _, payload := range [][]byte{nil, make([]byte, MaxFrame+1)} {
		if err := WriteFrame(io.Discard, payload); err == nil {
			t.Fatal("accepted invalid payload")
		}
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 2, 1})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated payload: %v", err)
	}
	if err := WriteFrame(shortWriter{}, []byte{1}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
}

type shortWriter struct{}

func (shortWriter) Write(payload []byte) (int, error) { return len(payload) - 1, nil }

type faultyConn struct {
	net.Conn
	deadlineErr error
	short       bool
}

func (conn faultyConn) SetDeadline(time.Time) error { return conn.deadlineErr }
func (conn faultyConn) Write(payload []byte) (int, error) {
	if conn.short {
		return len(payload) - 1, nil
	}
	return conn.Conn.Write(payload)
}

func TestForwardChecksDeadlinesAndShortWrites(t *testing.T) {
	failure := errors.New("deadline rejected")
	for _, test := range []struct {
		name string
		conn faultyConn
		want error
	}{
		{"deadline", faultyConn{deadlineErr: failure}, failure},
		{"short udp write", faultyConn{short: true}, io.ErrShortWrite},
	} {
		t.Run(test.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer closeTest(t, right)
			test.conn.Conn = left
			_, err := Forward(context.Background(), []byte{1}, "kdc:88", "udp", Options{
				DialContext: func(context.Context, string, string) (net.Conn, error) { return test.conn, nil },
			})
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if _, err := right.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("connection not closed: %v", err)
			}
		})
	}
}

func protocolReply(t *testing.T, code int32) []byte {
	t.Helper()
	reply := messages.NewKRBError(types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", "EXAMPLE.COM"}}, "EXAMPLE.COM", code, "synthetic")
	encoded, err := reply.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestRaceAutoFallback(t *testing.T) {
	for _, test := range []struct {
		name     string
		udpReply []byte
		dialErr  error
	}{
		{"response too big", protocolReply(t, errorcode.KRB_ERR_RESPONSE_TOO_BIG), nil},
		{"udp dial error", nil, errors.New("udp unavailable")},
		{"udp read error", nil, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			var networks []string
			var mu sync.Mutex
			var servers sync.WaitGroup
			serverErrors := make(chan error, 2)
			var feedback error
			var events []observe.ExchangeEvent
			options := Options{
				Hooks: observe.Hooks{Exchange: func(_ context.Context, event observe.ExchangeEvent) {
					events = append(events, event)
				}},
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					if address != "kdc:88" {
						return nil, errors.New("wrong address")
					}
					mu.Lock()
					networks = append(networks, network)
					mu.Unlock()
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > DialTimeout {
						return nil, errors.New("missing bounded dial deadline")
					}
					if network == "udp" && test.dialErr != nil {
						return nil, test.dialErr
					}
					left, right := net.Pipe()
					servers.Go(func() {
						defer closeTest(t, right)
						if err := right.SetDeadline(time.Now().Add(time.Second)); err != nil {
							serverErrors <- err
							return
						}
						var err error
						if network == "tcp" {
							_, err = ReadFrame(right)
							if err == nil {
								err = WriteFrame(right, []byte("tcp response"))
							}
						} else {
							_, err = io.ReadFull(right, make([]byte, 1))
							if err == nil && test.udpReply != nil {
								_, err = right.Write(test.udpReply)
							}
						}
						serverErrors <- err
					})
					return left, nil
				},
				BeginAttempt: func(realm, address string) (func(error), bool) {
					if realm != "example.com" || address != "kdc:88" {
						t.Errorf("wrong attribution %q %q", realm, address)
					}
					return func(err error) { feedback = err }, true
				},
			}
			got, realm, kind, err := Race(context.Background(), []byte{1}, []string{"kdc:88"}, "EXAMPLE.COM", "AS-REQ", "auto", options)
			servers.Wait()
			close(serverErrors)
			for err := range serverErrors {
				if err != nil {
					t.Fatal(err)
				}
			}
			if err != nil || string(got) != "tcp response" || realm != "EXAMPLE.COM" || kind != "AS-REQ" || feedback != nil {
				t.Fatalf("fallback: %q %q %q %v feedback=%v", got, realm, kind, err, feedback)
			}
			if !slices.Equal(networks, []string{"udp", "tcp"}) {
				t.Fatalf("transport order %v", networks)
			}
			if len(events) != 1 || events[0].Server != "kdc:88" || events[0].Address != "pipe" ||
				events[0].Transport != "tcp" || events[0].Request != "AS-REQ" {
				t.Fatal("fallback emitted a false UDP responder", events)
			}
		})
	}
}

func TestRaceProtocolClassification(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(map[bool]string{false: "terminal", true: "retry"}[retry], func(t *testing.T) {
			reply := protocolReply(t, errorcode.KDC_ERR_SVC_UNAVAILABLE)
			failure := errors.New("health feedback")
			var feedback error
			var server sync.WaitGroup
			classifications := 0
			options := Options{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					left, right := net.Pipe()
					server.Go(func() {
						defer closeTest(t, right)
						if _, err := ReadFrame(right); err == nil {
							_ = WriteFrame(right, reply)
						}
					})
					return left, nil
				},
				BeginAttempt: func(string, string) (func(error), bool) {
					return func(err error) { feedback = err }, true
				},
				Classify: func(err error) (error, bool) {
					var protocolError messages.KRBError
					if !errors.As(err, &protocolError) || protocolError.ErrorCode != errorcode.KDC_ERR_SVC_UNAVAILABLE {
						t.Errorf("wrong protocol error %v", err)
					}
					classifications++
					return failure, retry
				},
			}
			got, _, _, err := Race(context.Background(), []byte{1}, []string{"kdc:88"}, "REALM", "AS-REQ", "tcp", options)
			server.Wait()
			if feedback != failure || classifications != 1 { //nolint:errorlint // Feedback must preserve the classifier's exact error.
				t.Fatalf("classification %d feedback %v", classifications, feedback)
			}
			if retry {
				var protocolError messages.KRBError
				if !errors.As(err, &protocolError) || got != nil {
					t.Fatalf("retryable response returned as success: %x %v", got, err)
				}
			} else if err != nil || !bytes.Equal(got, reply) {
				t.Fatalf("terminal protocol reply lost: %x %v", got, err)
			}
		})
	}
}

func TestRaceCancellationJoinsFourWorkers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{}, 4)
	var active atomic.Int32
	var completed atomic.Int32
	var servers sync.WaitGroup
	serverDone := make(chan struct{}, 4)
	options := Options{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			active.Add(1)
			left, right := net.Pipe()
			servers.Go(func() {
				defer closeTest(t, right)
				if _, err := ReadFrame(right); err == nil {
					entered <- struct{}{}
					_, _ = right.Read(make([]byte, 1))
				}
				serverDone <- struct{}{}
			})
			return left, nil
		},
		BeginAttempt: func(string, string) (func(error), bool) {
			return func(err error) {
				if !errors.Is(err, context.Canceled) {
					t.Errorf("loser health feedback %v", err)
				}
				completed.Add(1)
			}, true
		},
	}
	done := make(chan error, 1)
	go func() {
		_, _, _, err := Race(ctx, []byte{1}, []string{"a", "b", "c", "d", "e", "f"}, "REALM", "AS-REQ", "tcp", options)
		done <- err
	}()
	for range 4 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("workers did not start")
		}
	}
	if active.Load() != 4 {
		t.Fatalf("worker bound exceeded: %d", active.Load())
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || completed.Load() != 4 || active.Load() != 4 {
			t.Fatalf("unjoined cancellation: %v completed=%d started=%d", err, completed.Load(), active.Load())
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not join workers")
	}
	servers.Wait()
	if len(serverDone) != 4 {
		t.Fatal("connections did not close")
	}
}

func TestRaceWinnerCancelsAndJoinsLosers(t *testing.T) {
	loserEntered := make(chan struct{})
	var completed atomic.Int32
	var servers sync.WaitGroup
	options := Options{
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			left, right := net.Pipe()
			servers.Go(func() {
				defer closeTest(t, right)
				if _, err := ReadFrame(right); err != nil {
					return
				}
				if address == "loser" {
					close(loserEntered)
					_, _ = right.Read(make([]byte, 1))
				} else {
					<-loserEntered
					_ = WriteFrame(right, []byte("winner"))
				}
			})
			return left, nil
		},
		BeginAttempt: func(_, address string) (func(error), bool) {
			return func(err error) {
				if address == "loser" && !errors.Is(err, context.Canceled) {
					t.Errorf("loser attributed as KDC failure: %v", err)
				}
				if address == "winner" && err != nil {
					t.Errorf("winner health failure: %v", err)
				}
				completed.Add(1)
			}, true
		},
	}
	got, _, _, err := Race(context.Background(), []byte{1}, []string{"winner", "loser"}, "REALM", "AS-REQ", "tcp", options)
	servers.Wait()
	if err != nil || string(got) != "winner" || completed.Load() != 2 {
		t.Fatalf("winner did not join loser: %q %v completed=%d", got, err, completed.Load())
	}
}

func TestRaceErrors(t *testing.T) {
	t.Run("invalid tcp response", func(t *testing.T) {
		var server sync.WaitGroup
		_, realm, kind, err := Race(context.Background(), []byte{1}, []string{"kdc:88"}, "REALM", "TGS-REQ", "tcp", Options{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				left, right := net.Pipe()
				server.Go(func() {
					defer closeTest(t, right)
					if _, err := ReadFrame(right); err == nil {
						_, _ = right.Write([]byte{0, 0, 0, 0})
					}
				})
				return left, nil
			},
		})
		server.Wait()
		if err == nil || !strings.Contains(err.Error(), "invalid kerberos tcp frame length") || realm != "REALM" || kind != "TGS-REQ" {
			t.Fatalf("invalid response: %q %q %v", realm, kind, err)
		}
	})
	t.Run("backoff", func(t *testing.T) {
		var admissions int
		_, _, _, err := Race(context.Background(), []byte{1}, []string{"kdc:88"}, "REALM", "AS-REQ", "tcp", Options{
			BeginAttempt: func(realm, address string) (func(error), bool) {
				admissions++
				if realm != "realm" || address != "kdc:88" {
					t.Errorf("unexpected admission for %q at %q", realm, address)
				}
				return func(error) { t.Error("denied attempt reported completion") }, false
			},
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				t.Error("backoff dialed")
				return nil, errors.New("unexpected dial")
			},
		})
		if admissions != 1 {
			t.Errorf("got %d admissions, want 1", admissions)
		}
		var dnsError *net.DNSError
		if !errors.As(err, &dnsError) || !dnsError.IsTemporary {
			t.Fatalf("backoff classification lost: %v", err)
		}
	})
	t.Run("joined dial errors", func(t *testing.T) {
		first, second := errors.New("first"), errors.New("second")
		_, _, _, err := Race(context.Background(), []byte{1}, []string{"a", "b"}, "REALM", "AS-REQ", "tcp", Options{
			DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
				if address == "a" {
					return nil, first
				}
				return nil, second
			},
		})
		if !errors.Is(err, first) || !errors.Is(err, second) {
			t.Fatalf("errors not joined: %v", err)
		}
	})
	t.Run("no candidates", func(t *testing.T) {
		_, _, _, err := Race(context.Background(), []byte{1}, nil, "REALM", "AS-REQ", "tcp", Options{})
		if err == nil || err.Error() != "no KDC response" {
			t.Fatal(err)
		}
	})
}

func asRequest(t *testing.T) []byte {
	t.Helper()
	request := messages.ASReq{KDCReqFields: messages.KDCReqFields{
		PVNO: 5, MsgType: 10,
		ReqBody: messages.KDCReqBody{
			Realm: "example.com",
			CName: types.PrincipalName{NameType: 1, NameString: []string{"user"}},
			SName: types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", "EXAMPLE.COM"}},
			Nonce: 1, EType: []int32{18},
		},
	}}
	payload, err := request.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

type trackedBody struct {
	io.Reader
	closed bool
}

func (body *trackedBody) Close() error { body.closed = true; return nil }

func proxyRequest(t *testing.T, payload []byte) *http.Request {
	t.Helper()
	message, err := types.NewKDCProxyMessage(payload, "example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := message.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, "https://operation.invalid/KdcProxy", bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func TestProxyRoundTrip(t *testing.T) {
	payload := asRequest(t)
	request := proxyRequest(t, payload)
	body := &trackedBody{Reader: request.Body}
	request.Body = body
	var server sync.WaitGroup
	reply := protocolReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED)
	response, err := ProxyRoundTrip(context.Background(), request, func(_ context.Context, realm string) ([]string, error) {
		if realm != "EXAMPLE.COM" {
			t.Fatalf("provider realm %q", realm)
		}
		return []string{"kdc:88"}, nil
	}, Options{DialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
		if network != "udp" {
			t.Errorf("unexpected transport %q", network)
		}
		left, right := net.Pipe()
		server.Go(func() {
			defer closeTest(t, right)
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(right, got); err == nil && bytes.Equal(got, payload) {
				_, _ = right.Write(reply)
			}
		})
		return left, nil
	}})
	server.Wait()
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, response.Body)
	if !body.closed || response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/kerberos" || response.Request != request {
		t.Fatalf("invalid HTTP envelope: closed=%v response=%+v", body.closed, response)
	}
	encoded, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var message types.KDCProxyMessage
	if decodeErr := message.Unmarshal(encoded); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	got, err := message.KerberosMessage()
	if err != nil || !bytes.Equal(got, reply) {
		t.Fatalf("reply envelope: %x %v", got, err)
	}
}

func TestProxyRoundTripErrorsCloseBody(t *testing.T) {
	failure := errors.New("provider failed")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, test := range []struct {
		name    string
		ctx     context.Context
		request *http.Request
		want    error
	}{
		{"invalid envelope", context.Background(), &http.Request{Body: io.NopCloser(strings.NewReader("invalid"))}, nil},
		{"oversized envelope", context.Background(), &http.Request{Body: io.NopCloser(bytes.NewReader(make([]byte, MaxFrame+4097)))}, nil},
		{"invalid kerberos", context.Background(), proxyRequest(t, []byte{1}), nil},
		{"provider", context.Background(), proxyRequest(t, asRequest(t)), failure},
		{"cancel", canceled, proxyRequest(t, asRequest(t)), context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := &trackedBody{Reader: test.request.Body}
			test.request.Body = body
			response, err := ProxyRoundTrip(test.ctx, test.request, func(context.Context, string) ([]string, error) {
				if test.name != "provider" {
					t.Error("invalid/canceled request reached provider")
				}
				return nil, failure
			}, Options{})
			if response != nil {
				if closeErr := response.Body.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			}
			if err == nil || (test.want != nil && !errors.Is(err, test.want)) || !body.closed {
				t.Fatalf("error=%v closed=%v", err, body.closed)
			}
		})
	}
}

type stubReadConn struct {
	net.Conn
	readN   int
	readErr error
}

func (c stubReadConn) SetDeadline(time.Time) error { return nil }
func (c stubReadConn) Write(p []byte) (int, error) { return len(p), nil }
func (c stubReadConn) Read([]byte) (int, error)    { return c.readN, c.readErr }
func (c stubReadConn) Close() error                { return nil }
func (c stubReadConn) RemoteAddr() net.Addr        { return nil }

func TestExchangeDefensiveGuardsAndTCPVectoredWrite(t *testing.T) {
	t.Run("nil dial conn", func(t *testing.T) {
		_, err := Forward(t.Context(), []byte{1}, "kdc:88", "udp", Options{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, nil },
		})
		if err == nil {
			t.Fatal("expected error when dialer returns nil conn")
		}
	})
	t.Run("negative read count does not panic", func(t *testing.T) {
		data, err := Forward(t.Context(), []byte{1}, "kdc:88", "udp", Options{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return stubReadConn{readN: -1, readErr: errors.New("synthetic read error")}, nil
			},
		})
		if err == nil || data != nil {
			t.Fatalf("got (%v, %v), want (nil, error)", data, err)
		}
	})
	t.Run("empty udp datagram rejected", func(t *testing.T) {
		data, err := Forward(t.Context(), []byte{1}, "kdc:88", "udp", Options{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return stubReadConn{readN: 0, readErr: nil}, nil
			},
		})
		if err == nil || data != nil {
			t.Fatalf("got (%v, %v), want (nil, error)", data, err)
		}
	})
	t.Run("unsupported transport and oversized udp rejected before dial", func(t *testing.T) {
		dialed := false
		opts := Options{DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("unexpected dial")
		}}
		if _, err := Forward(t.Context(), []byte{1}, "kdc:88", "invalid", opts); err == nil || dialed {
			t.Fatalf("unsupported transport: err=%v dialed=%t", err, dialed)
		}
		if _, err := Forward(t.Context(), make([]byte, maxUDPPacketBytes+1), "kdc:88", "udp", opts); err == nil || dialed {
			t.Fatalf("oversized udp payload: err=%v dialed=%t", err, dialed)
		}
	})
	t.Run("auto skips udp for payloads larger than datagram limit", func(t *testing.T) {
		largePayload := bytes.Repeat([]byte{0x42}, maxUDPPacketBytes+1)
		var networks []string
		var server sync.WaitGroup
		got, _, _, err := Race(t.Context(), largePayload, []string{"kdc:88"}, "EXAMPLE.COM", "AS-REQ", "auto", Options{
			DialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
				networks = append(networks, network)
				left, right := net.Pipe()
				server.Go(func() {
					defer closeTest(t, right)
					if frame, readErr := ReadFrame(right); readErr == nil && len(frame) == len(largePayload) {
						_ = WriteFrame(right, []byte("ok"))
					}
				})
				return left, nil
			},
		})
		server.Wait()
		if err != nil || string(got) != "ok" || !slices.Equal(networks, []string{"tcp"}) {
			t.Fatalf("auto large payload: got=%q err=%v networks=%v", got, err, networks)
		}
	})
	t.Run("tcp socket vectored write round trip", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer closeTest(t, ln)
		var server sync.WaitGroup
		server.Go(func() {
			peer, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer closeTest(t, peer)
			if frame, readErr := ReadFrame(peer); readErr == nil {
				_ = WriteFrame(peer, frame)
			}
		})
		payload := bytes.Repeat([]byte{0x5a}, 8192)
		got, err := Forward(t.Context(), payload, ln.Addr().String(), "tcp", Options{})
		server.Wait()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("tcp round trip: len=%d err=%v", len(got), err)
		}
	})
	t.Run("proxy target domain mismatch rejected", func(t *testing.T) {
		msg, err := types.NewKDCProxyMessage(asRequest(t), "OTHER.EXAMPLE", 0)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := msg.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://operation.invalid/KdcProxy", bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ProxyRoundTrip(t.Context(), req, func(context.Context, string) ([]string, error) {
			t.Error("mismatched TargetDomain reached provider")
			return nil, errors.New("unexpected")
		}, Options{})
		if resp != nil {
			if closeErr := resp.Body.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil {
			t.Fatal("expected error for mismatched TargetDomain")
		}
	})
	t.Run("extract realm tag guards and tail candidate queue", func(t *testing.T) {
		for _, bad := range [][]byte{
			nil,
			{asnAppTagKRBError, 0x00},
			{asnAppTagASReq, 0x00},
			{asnAppTagTGSReq, 0x00},
			protocolReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED),
		} {
			if _, _, err := ExtractRealm(bad); err == nil {
				t.Fatalf("ExtractRealm(%x) unexpectedly succeeded", bad)
			}
		}
		candidates := []string{"c0", "c1", "c2", "c3", "c4", "c5", "c6", "winner"}
		var server sync.WaitGroup
		got, _, _, err := Race(t.Context(), []byte{1}, candidates, "EXAMPLE.COM", "AS-REQ", "tcp", Options{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				if addr != "winner" {
					return nil, errors.New("unreachable")
				}
				left, right := net.Pipe()
				server.Go(func() {
					defer closeTest(t, right)
					if _, readErr := ReadFrame(right); readErr == nil {
						_ = WriteFrame(right, []byte("tail-ok"))
					}
				})
				return left, nil
			},
		})
		server.Wait()
		if err != nil || string(got) != "tail-ok" {
			t.Fatalf("tail candidate race: got=%q err=%v", got, err)
		}
	})
	t.Run("single candidate cancellation wraps context error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var server sync.WaitGroup
		_, _, _, err := Race(ctx, []byte{1}, []string{"kdc:88"}, "EXAMPLE.COM", "AS-REQ", "tcp", Options{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				left, right := net.Pipe()
				server.Go(func() {
					defer closeTest(t, right)
					if _, readErr := ReadFrame(right); readErr == nil {
						cancel()
						_, _ = right.Read(make([]byte, 1))
					}
				})
				return left, nil
			},
		})
		server.Wait()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("single candidate cancel error = %v, want context.Canceled", err)
		}
	})
}
