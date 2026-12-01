package kdcforward

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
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
