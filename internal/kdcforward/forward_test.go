package kdcforward

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/msgtype"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestRaceEndpointBudget(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		budget time.Duration
	}{
		{name: "dial cap", budget: 10 * time.Second},
		{name: "shorter caller deadline", budget: time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			overall, cancel := context.WithTimeout(t.Context(), tt.budget)
			defer cancel()
			callerDeadline, _ := overall.Deadline()
			seen := make(chan time.Time, 1)
			rejected := errors.New("fixture dial failure")
			start := time.Now()
			_, err := Race(overall, nil, []string{"fixture"}, "EXAMPLE.TEST", "tcp", Options{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					deadline, _ := ctx.Deadline()
					seen <- deadline
					return nil, rejected
				},
			})
			if !errors.Is(err, rejected) {
				t.Fatalf("race error = %v, want dial failure", err)
			}
			deadline := <-seen
			if tt.budget < DialTimeout {
				if deadline != callerDeadline {
					t.Fatalf("dial deadline = %v, want caller deadline %v", deadline, callerDeadline)
				}
			} else if elapsed := deadline.Sub(start); elapsed < DialTimeout || elapsed > DialTimeout+time.Second {
				t.Fatalf("dial deadline offset = %s, want approximately %s", elapsed, DialTimeout)
			}
		})
	}
}

func TestRaceWinnerJoinsLosingAttempt(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	loserStarted := make(chan struct{})
	loserFeedback := make(chan error, 1)
	var peers sync.WaitGroup
	defer peers.Wait()
	opts := Options{
		BeginAttempt: func(_, candidate string) (func(error), bool) {
			if candidate == "loser" {
				return func(err error) { loserFeedback <- err }, true
			}
			return nil, true
		},
		DialContext: func(ctx context.Context, _, candidate string) (net.Conn, error) {
			if candidate == "loser" {
				close(loserStarted)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			select {
			case <-loserStarted:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			wire, peer := net.Pipe()
			peers.Go(func() {
				defer func() { _ = peer.Close() }()
				if _, err := ReadFrame(peer); err == nil {
					if err := WriteFrame(peer, []byte("reply")); err != nil {
						t.Error(err)
					}
				}
			})
			return wire, nil
		},
	}
	reply, err := Race(ctx, []byte("request"), []string{"winner", "loser"}, "EXAMPLE.TEST", "tcp", opts)
	if err != nil || string(reply) != "reply" {
		t.Fatalf("race = %q, %v; want reply", reply, err)
	}
	select {
	case err := <-loserFeedback:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("loser feedback = %v, want canceled", err)
		}
	default:
		t.Fatal("race returned before the loser finished")
	}
}

func TestRaceClassifiesProtocolReply(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		code  int32
		retry bool
	}{
		{name: "terminal", code: errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN},
		{name: "retryable", code: errorcode.KDC_ERR_SVC_UNAVAILABLE, retry: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const realm = "EXAMPLE.TEST"
			principal := types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", realm}}
			reply := messages.NewKRBError(principal, realm, tt.code, "synthetic reply")
			packet, err := reply.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			feedback := errors.New("fixture route feedback")
			var reported error
			var peers sync.WaitGroup
			defer peers.Wait()
			opts := Options{
				BeginAttempt: func(_, _ string) (func(error), bool) {
					return func(err error) { reported = err }, true
				},
				Classify: func(err error) (error, bool) {
					if protocol, ok := errors.AsType[messages.KRBError](err); !ok || protocol.ErrorCode != tt.code {
						t.Errorf("classifier received %v, want protocol code %d", err, tt.code)
					}
					return feedback, tt.retry
				},
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					wire, peer := net.Pipe()
					peers.Go(func() {
						defer func() { _ = peer.Close() }()
						if _, readErr := ReadFrame(peer); readErr == nil {
							if writeErr := WriteFrame(peer, packet); writeErr != nil {
								t.Error(writeErr)
							}
						}
					})
					return wire, nil
				},
			}
			got, raceErr := Race(t.Context(), []byte("request"), []string{"fixture"}, realm, "tcp", opts)
			if !errors.Is(reported, feedback) {
				t.Fatalf("route feedback = %v, want classifier result", reported)
			}
			if tt.retry {
				protocol, ok := errors.AsType[messages.KRBError](raceErr)
				if got != nil || !ok || protocol.ErrorCode != tt.code {
					t.Fatalf("retryable reply = %x, %v; want typed protocol error", got, raceErr)
				}
			} else if raceErr != nil || !bytes.Equal(got, packet) {
				t.Fatalf("terminal reply = %x, %v; want original packet", got, raceErr)
			}
		})
	}
}

type faultyForwardConn struct {
	net.Conn
	readN   int
	readErr error
}

func (c *faultyForwardConn) Read([]byte) (int, error)         { return c.readN, c.readErr }
func (c *faultyForwardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *faultyForwardConn) Close() error                     { return nil }
func (c *faultyForwardConn) SetDeadline(time.Time) error      { return nil }
func (c *faultyForwardConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *faultyForwardConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *faultyForwardConn) SetReadDeadline(time.Time) error  { return nil }
func (c *faultyForwardConn) SetWriteDeadline(time.Time) error { return nil }

func syntheticASRequest(t *testing.T, realm string) []byte {
	t.Helper()
	req := messages.ASReq{KDCReqFields: messages.KDCReqFields{
		PVNO:    5,
		MsgType: msgtype.KRB_AS_REQ,
		ReqBody: messages.KDCReqBody{
			Realm: realm,
			Till:  time.Now().UTC().Add(time.Hour),
			Nonce: 1,
			EType: []int32{18},
		},
	}}
	encoded, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestForwardDefensiveGuardsAndProxyValidation(t *testing.T) {
	t.Parallel()

	t.Run("nil conn negative read empty udp and transport bounds", func(t *testing.T) {
		if _, err := Race(t.Context(), []byte{1}, []string{"kdc:88"}, "EXAMPLE.TEST", "udp", Options{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, nil },
		}); err == nil {
			t.Fatal("expected error when dialer returns nil net.Conn")
		}
		if _, err := Race(t.Context(), []byte{1}, []string{"kdc:88"}, "EXAMPLE.TEST", "udp", Options{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &faultyForwardConn{readN: -1, readErr: io.ErrUnexpectedEOF}, nil
			},
		}); err == nil {
			t.Fatal("expected error on negative UDP read")
		}
		if _, err := Race(t.Context(), []byte{1}, []string{"kdc:88"}, "EXAMPLE.TEST", "udp", Options{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &faultyForwardConn{readN: 0, readErr: nil}, nil
			},
		}); err == nil {
			t.Fatal("expected error on 0-byte UDP datagram")
		}
		dialed := false
		opts := Options{DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("unexpected dial")
		}}
		if _, err := Race(t.Context(), []byte{1}, []string{"kdc:88"}, "EXAMPLE.TEST", "bogus", opts); err == nil || dialed {
			t.Fatalf("unsupported transport: err=%v dialed=%t", err, dialed)
		}
		if _, err := Race(t.Context(), make([]byte, maxUDPPacketBytes+1), []string{"kdc:88"}, "EXAMPLE.TEST", "udp", opts); err == nil || dialed {
			t.Fatalf("oversized udp payload: err=%v dialed=%t", err, dialed)
		}
	})

	t.Run("auto skips udp for large payload", func(t *testing.T) {
		large := bytes.Repeat([]byte{0x42}, maxUDPPacketBytes+1)
		var networks []string
		var peers sync.WaitGroup
		got, err := Race(t.Context(), large, []string{"kdc:88"}, "EXAMPLE.TEST", "auto", Options{
			DialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
				networks = append(networks, network)
				left, right := net.Pipe()
				peers.Go(func() {
					defer func() { _ = right.Close() }()
					if frame, readErr := ReadFrame(right); readErr == nil && len(frame) == len(large) {
						_ = WriteFrame(right, []byte("tcp-ok"))
					}
				})
				return left, nil
			},
		})
		peers.Wait()
		if err != nil || string(got) != "tcp-ok" || !slices.Equal(networks, []string{"tcp"}) {
			t.Fatalf("auto large payload: got=%q err=%v networks=%v", got, err, networks)
		}
	})

	t.Run("proxy target domain mismatch and body close on early error", func(t *testing.T) {
		msg, err := types.NewKDCProxyMessage(syntheticASRequest(t, "EXAMPLE.TEST"), "OTHER.EXAMPLE", 0)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := msg.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://kdc.invalid/KdcProxy", bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ProxyRoundTrip(t.Context(), req, func(context.Context, string) ([]string, error) {
			t.Error("mismatched TargetDomain reached provider")
			return nil, errors.New("unexpected")
		}, Options{})
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatal("expected error on TargetDomain mismatch")
		}
	})
}
