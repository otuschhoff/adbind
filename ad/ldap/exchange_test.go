package ldap

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/testldap"
	"github.com/otuschhoff/adbind/ad/observe"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

// Ensure fixture exchanges span a Windows clock tick without changing production timing.
const exchangeClockTickDelay = 20 * time.Millisecond

func TestLDAPExchangeReportsEveryPageAndReusedSessionPeer(t *testing.T) {
	var calls atomic.Int32
	var events []observe.ExchangeEvent
	var mu sync.Mutex
	var traces []observe.TraceEvent
	client, peer := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		time.Sleep(exchangeClockTickDelay)
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		cookie := ""
		if calls.Add(1)%2 == 1 {
			cookie = "next"
		}
		return [][]byte{
			testldap.Entry(id, "CN=private,DC=example,DC=test", map[string][]string{"mail": {"private@example.test"}}),
			testldap.Done(id, 0, page(cookie)),
		}, nil
	}, func(options *Options) {
		options.Hooks.Exchange = func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }
		options.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
			mu.Lock()
			defer mu.Unlock()
			traces = append(traces, event)
		}
	})
	address := peer.Listen()
	client.options.Dialer = &exchangeDialer{address: address}
	for range 2 {
		if _, err := client.Search(t.Context(), query()); err != nil {
			t.Fatal(err)
		}
	}
	if len(events) != 5 || events[0].Request != "connect" || calls.Load() != 4 {
		t.Fatal("LDAP connection/page attribution lost", events)
	}
	for index, event := range events {
		if event.Protocol != "ldap" || event.Server != "dc.example.test:636" || event.Address != address ||
			event.Transport != "tcp" || event.Outcome != observe.Success || event.Duration <= 0 ||
			index > 0 && event.Request != "search" {
			t.Fatal("LDAP did not retain the actual peer across session reuse", event)
		}
		var connections, responses, searches, tls int
		for _, event := range traces {
			if event.Phase != observe.TraceCompleted {
				continue
			}
			if event.ID == 0 || event.Duration < 0 || event.Outcome != observe.Success {
				t.Fatal("invalid completed scope", event)
			}
			switch event.Kind {
			case observe.ConnectionTrace:
				connections++
				if event.Address != address || event.Response || event.Protocol != "ldap" {
					t.Fatal(event)
				}
			case observe.ExchangeTrace:
				responses++
				if !event.Response || event.Operation != "search" || event.Address != address ||
					event.ParentID == 0 || event.Protocol != "ldap" {
					t.Fatal(event)
				}
			case observe.OperationTrace:
				if event.Operation == "ldap_search" {
					searches++
				}
				if event.Operation == "ldap_tls" {
					tls++
				}
			case observe.OSOperationTrace:
				t.Fatal("unexpected OS-managed operation in the LDAP fixture", event)
			}
		}
		if connections != 1 || responses != 4 || searches != 2 || tls != 1 {
			t.Fatal("connect, page and aggregate events double counted or session reuse changed", traces)
		}
	}
}

type exchangeDialer struct{ address string }

func TestLDAPFailedSearchRetainsServerAttribution(t *testing.T) {
	var events []observe.ExchangeEvent
	var attempt observe.TraceEvent
	client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		return [][]byte{testldap.Done(id, ldapwire.LDAPResultUnavailable, nil)}, nil
	}, func(options *Options) {
		options.Hooks.Exchange = func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }
		options.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
			if event.Kind == observe.ExchangeTrace && event.Phase == observe.TraceCompleted {
				attempt = event
			}
		}
	})
	if _, err := client.Search(t.Context(), query()); !ldapwire.IsErrorWithCode(err, ldapwire.LDAPResultUnavailable) {
		t.Fatal("LDAP failure lost", err)
	}
	if len(events) != 2 || events[1].Request != "search" || events[1].Outcome != observe.Failed ||
		events[1].Server != "dc.example.test:636" || events[1].Address != "pipe" {
		t.Fatal("failed LDAP request lost its peer before disconnect", events)
	}
	if !attempt.Response || attempt.Outcome != observe.Failed || attempt.Address != "pipe" {
		t.Fatal("server error response confused with unreachable transport", attempt)
	}
}

func (dialer *exchangeDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	time.Sleep(exchangeClockTickDelay)
	return (&net.Dialer{}).DialContext(ctx, network, dialer.address)
}

func TestLDAPTraceCancellationDeadlineAndLocalValidation(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "invalid_filter"} {
		t.Run(mode, func(t *testing.T) {
			started := make(chan struct{})
			var once sync.Once
			var events []observe.TraceEvent
			client, _ := fixtureClient(t, func(*ber.Packet) ([][]byte, error) {
				once.Do(func() { close(started) })
				return nil, nil
			}, func(options *Options) {
				options.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
					if event.Kind == observe.ExchangeTrace && event.Operation == "search" {
						events = append(events, event)
					}
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, time.Second)
				defer stop()
			}
			request := query()
			if mode == "invalid_filter" {
				request.Filter = "("
			}
			done := make(chan error, 1)
			go func() { _, err := client.Search(ctx, request); done <- err }()
			if mode == "canceled" {
				select {
				case <-started:
					cancel()
				case <-ctx.Done():
					t.Fatal("request did not start")
				case err := <-done:
					t.Fatal("request failed before dispatch", err)
				}
			}
			err := <-done
			if err == nil {
				t.Fatal("failed search returned success")
			}
			if mode == "invalid_filter" {
				if len(events) != 0 {
					t.Fatal("local filter encoding counted as a wire attempt", events)
				}
				return
			}
			wantErr, outcome := context.Canceled, observe.Canceled
			if mode == "deadline" {
				wantErr, outcome = context.DeadlineExceeded, observe.Deadline
			}
			if !errors.Is(err, wantErr) || len(events) != 2 || events[1].Outcome != outcome ||
				events[1].Response || events[1].Address != "pipe" || events[0].ID != events[1].ID {
				t.Fatal("LDAP cancellation/deadline attribution lost", err, events)
			}
		})
	}
}
