package kdc

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
)

func TestAttemptObservationsIncludeCanceledLosersAndErrorReplies(t *testing.T) {
	var mu sync.Mutex
	var events []observe.TraceEvent
	started := make(chan struct{})
	reply := protocolReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED)
	options := Options{
		Hooks: observe.Hooks{Trace: func(_ context.Context, event observe.TraceEvent) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, event)
		}},
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			if address == "loser.example.test:88" {
				close(started)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			<-started
			left, right := net.Pipe()
			go func() {
				defer closeTest(t, right)
				var request [1]byte
				if _, err := right.Read(request[:]); err != nil {
					t.Error(err)
					return
				}
				if _, err := right.Write(reply); err != nil {
					t.Error(err)
				}
			}()
			return left, nil
		},
	}
	got, _, _, err := Race(t.Context(), []byte{1}, []string{"loser.example.test:88", "winner.example.test:88"},
		"EXAMPLE.TEST", "AS-REQ", "udp", options)
	if err != nil || len(got) == 0 {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	var attempts, responses, canceled int
	for _, event := range events {
		if event.Kind != observe.ExchangeTrace {
			continue
		}
		if event.Phase == observe.TraceStarted {
			attempts++
			continue
		}
		if event.Kind != observe.ExchangeTrace || event.Protocol != "kerberos" || event.Transport != "udp" {
			t.Fatal(event)
		}
		if event.Response && event.Outcome == observe.Success && event.Server == "winner.example.test:88" {
			responses++
		}
		if !event.Response && event.Outcome == observe.Canceled && event.Server == "loser.example.test:88" {
			canceled++
		}
	}
	if attempts != 2 || responses != 1 || canceled != 1 || len(events) != 6 {
		t.Fatal("KDC error response/canceled loser misattributed", events)
	}
}

func TestAttemptObservationsClassifyFailureCancellationAndDeadline(t *testing.T) {
	for _, mode := range []observe.Outcome{observe.Failed, observe.Canceled, observe.Deadline} {
		t.Run(string(mode), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == observe.Deadline {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 20*time.Millisecond)
				defer stop()
			}
			var events []observe.TraceEvent
			_, err := Forward(ctx, []byte{1}, "dc.example.test:88", "tcp", Options{
				Hooks: observe.Hooks{Trace: func(_ context.Context, event observe.TraceEvent) { events = append(events, event) }},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					if mode == observe.Failed {
						return nil, errors.New("private transport detail")
					}
					if mode == observe.Canceled {
						cancel()
					}
					<-ctx.Done()
					return nil, ctx.Err()
				},
			})
			if err == nil || len(events) != 2 || events[1].Response || events[1].Outcome != mode ||
				events[1].Server != "dc.example.test:88" || events[1].Address != "" {
				t.Fatal("failure attribution lost", err, events)
			}
		})
	}
}
